# Conduit Wire Protocol (CWP/2), Storage Format, and Threat Model

This document specifies the hybrid post-quantum wire protocol (`CWP/2`), transport encapsulations, authoritative DNS handling, lease semantics, durable encrypted storage and anchored audit formats, collision rules, and threat model of the Conduit embeddable session and listener backend.

---

## 1. Cryptographic Building Blocks & Post-Quantum Posture

Conduit uses only established, standardized cryptographic algorithms from Go 1.26's standard library (`crypto/*`) and Cloudflare's `circl` implementation of NIST FIPS 204 (`github.com/cloudflare/circl/sign/mldsa/mldsa87`). No custom cryptographic primitives are invented.

Conduit enforces **hybrid post-quantum cryptography with no classical-only downgrade**: every key exchange and digital signature combines a NIST-standardized post-quantum primitive with a classical primitive, and **both halves must succeed** for key agreement or authentication to pass.

| Purpose | Algorithm / Standard | Library |
|---|---|---|
| Ephemeral Key Agreement (forward secrecy) | Hybrid **ML-KEM-1024** (NIST FIPS 203, 1568B EK / 1568B CT) + **ECDH P-384** (NIST SP 800-56A, 97B uncompressed point) | `crypto/mlkem`, `crypto/ecdh` |
| Mutual Identity Signatures & Audit Anchors | Hybrid composite **ML-DSA-87** (NIST FIPS 204, 2592B pub / 4896B priv / 4627B sig) + **Ed25519** (RFC 8032, 32B pub / 64B priv / 64B sig) | `circl/sign/mldsa/mldsa87`, `crypto/ed25519` |
| Key Derivation | **HKDF-SHA384** (RFC 5869, FIPS 180-4) | `crypto/hkdf`, `crypto/sha512` |
| Transcript, Snapshot, Audit & Token Digests | **SHA-384** (FIPS 180-4, 48-byte digest) | `crypto/sha512` |
| Authenticated Wire & At-Rest Encryption | **AES-256-GCM** (NIST SP 800-38D, 256-bit key, 96-bit nonce, 128-bit tag) | `crypto/aes`, `crypto/cipher` |
| Wire Nonce Construction | Directional 96-bit base IV XOR 64-bit monotonic seq (TLS 1.3 RFC 8446 §5.3) | `encoding/binary` |
| HTTPS Transport Layer | **TLS 1.3** (`MinVersion: tls.VersionTLS13`) with **hybrid post-quantum key-exchange groups only** (`SecP384r1MLKEM1024`, `X25519MLKEM768`; classical-only groups rejected) + self-signed **ECDSA P-384** leaf certs | `crypto/tls`, `crypto/ecdsa`, `crypto/x509` |
| Control Bearer Comparison | Constant-time compare over SHA-384 digests | `crypto/subtle` |
| Randomness & Identities | OS CSPRNG | `crypto/rand` |
| WAL Record Checksums | CRC32C (Castagnoli) | `hash/crc32` |

### Known-Answer Tests (KATs) & Compliance Caveat

- **Published Test Vectors (`pkg/protocol/vectors_test.go`)**: Deterministic unit tests verify the underlying cryptographic primitives against official standards vectors: RFC 5869 (HKDF), NIST SP 800-38D (AES-256-GCM), RFC 8032 (Ed25519), NIST FIPS 203 (ML-KEM-1024 deterministic keygen + encaps/decaps), and NIST FIPS 204 (ML-DSA-87 deterministic sign/verify + context binding).
- **Terminology**: Both `CWP/2` and the HTTPS TLS 1.3 transport are **hybrid post-quantum** (not purely PQ-only), pairing post-quantum lattice primitives (`ML-KEM-1024` / `ML-KEM-768`, `ML-DSA-87`) with classical elliptic-curve primitives (`P-384` / `X25519`, `Ed25519`) while forbidding classical-only fallback.
- **Formal Compliance Caveat**: While primitive selection aligns with CNSA 2.0 / NIST FIPS 203 & 204 guidance, **claiming formal regulatory or CNSA 2.0 compliance requires (1) an independent third-party cryptographic review of the `CWP/2` protocol composition and implementation, and (2) execution using FIPS 140-3 validated cryptographic modules** (Go's standard library + third-party `circl` do not constitute a validated module without a certified build/environment).

---

## 2. Wire Protocol Specification (`CWP/2`)

### 2.1 Binary Frame Envelope

Every `CWP/2` frame uses network byte order (big-endian) with a fixed **38-byte header** followed by `BodyLen` bytes of body:

```
 0               1               2               3
+---------------+---------------+---------------+---------------+
| Magic0 ('C')  | Magic1 ('W')  |  Version (2)  |    MsgType    |  bytes 0..3
+---------------+---------------+---------------+---------------+
|          Flags (uint16)       |         SessionID[0..1]       |  bytes 4..7
+---------------+---------------+---------------+---------------+
|                       SessionID[2..15]                        |  bytes 8..21
+---------------+---------------+---------------+---------------+
|                        Epoch (uint32)                         |  bytes 22..25
+---------------+---------------+---------------+---------------+
|                        Seq (uint64)                           |  bytes 26..33
+---------------+---------------+---------------+---------------+
|                       BodyLen (uint32)                        |  bytes 34..37
+---------------+---------------+---------------+---------------+
|                    Body (BodyLen bytes)                       |  bytes 38..
+---------------------------------------------------------------+
```

- **Strict Version Enforcement**: Frames with `Version != 2` (including legacy `CWP/1`) are immediately rejected with `ErrProtocolViolation`; no protocol downgrade is permitted.
- **Size Enforcement Before Allocation**: `BodyLen` is checked against `Limits.MaxFrameBytes` (default 64 KiB) immediately upon decoding the 38-byte header, prior to allocating any body buffer.
- **Flags**:
  - `0x0001` (`FlagEncrypted`): MUST be set on all session stream messages (`0x10..0x16`, `0x20..0x23`) and MUST be clear on handshake/pre-auth error messages (`0x01..0x0F`).
  - `0x0002` (`FlagCapStreams`): reserved capability bit advertising multiplexed-stream support on stream-capable peers.
- **AEAD Binding**: For encrypted frames, the exact 38-byte encoded header is passed as **Additional Authenticated Data (AAD)** to AES-256-GCM. Tampering with `Version`, `MsgType`, `Flags`, `SessionID`, `Epoch`, `Seq`, or `BodyLen` deterministically fails authentication.
- **Nonce Construction**:
  - `nonce[0:12] = base_iv[0:12] XOR (0x00000000 || uint64_be(Seq))`
  - Directional keys (`32B`) and base IVs (`12B`) for `c2s` and `s2c` are derived independently via `HKDF-SHA384` for every `Epoch`.
  - `Seq` starts at `1` per direction per epoch and never wraps (`Seq == MaxUint64` triggers rejection/rekey).

### 2.2 Message Types

| Code | Name | Encrypted | Direction | Wire Body Contents |
|---|---|---|---|---|
| `0x01` | `MsgHelloInit` | No | C → S | `ClientID[16] \|\| ClientP384Pub[97] \|\| ClientMLKEMEK[1568] \|\| ClientNonce[32] \|\| ClientTS[8]` (1,721 bytes) |
| `0x02` | `MsgHelloChallenge` | No | S → C | `ServerP384Pub[97] \|\| ServerMLKEMCT[1568] \|\| ServerNonce[32] \|\| ServerKeyID[8] \|\| u16+ListenerID \|\| u16+TenantID \|\| ServerSig[4691]` |
| `0x03` | `MsgHelloFinish` | No | C → S | `ClientSig[4691]` (4,691 bytes) |
| `0x04` | `MsgResumeInit` | No | C → S | `ClientID[16] \|\| ClientP384Pub[97] \|\| ClientMLKEMEK[1568] \|\| ClientNonce[32] \|\| ClientTS[8] \|\| LastTaskSeq[8]` (1,729 bytes) |
| `0x05` | `MsgResumeChallenge` | No | S → C | `ServerP384Pub[97] \|\| ServerMLKEMCT[1568] \|\| ServerNonce[32] \|\| ServerKeyID[8] \|\| LastResultSeq[8] \|\| u16+ListenerID \|\| u16+TenantID \|\| ServerSig[4691]` |
| `0x06` | `MsgResumeFinish` | No | C → S | `ClientSig[4691]` (4,691 bytes) |
| `0x0F` | `MsgError` | No | S → C | `Code[2] \|\| u16+Message` |
| `0x10` | `MsgSessionReady` | Yes | S → C | `AckedTaskSeq[8] \|\| AckedResultSeq[8] \|\| LeaseExpiresUnix[8]` (24 bytes plaintext) |
| `0x11` | `MsgTaskPush` | Yes | S → C | `TaskSeq[8] \|\| u16+TaskID \|\| u32+Payload` |
| `0x12` | `MsgTaskResult` | Yes | C → S | `ResultSeq[8] \|\| TaskSeq[8] \|\| ResultCode[4] \|\| u16+TaskID \|\| u32+Payload` |
| `0x13` | `MsgAck` | Yes | Both | `AckTaskSeq[8] \|\| AckResultSeq[8]` (16 bytes plaintext) |
| `0x14` | `MsgHeartbeat` | Yes | Both | `AckTaskSeq[8] \|\| AckResultSeq[8] \|\| TimestampUnixNano[8]` (24 bytes plaintext) |
| `0x15` | `MsgClose` | Yes | Both | `Code[2] \|\| u16+Reason` |
| `0x16` | `MsgKeyUpdate` | Yes | S → C | `KeyTransitionPayload{OldKeyID[8] \|\| NewKeyID[8] \|\| NewPubKey[2624] \|\| ValidFrom[8] \|\| Signature[4691]}` |
| `0x20` | `MsgStreamOpen` | Yes | Both | `StreamID[4] \|\| Kind[1] \|\| InitialWindow[4] \|\| Offset[8] \|\| TotalLen[8] \|\| u16+Name \|\| u8+SHA384` (`Kind`: 1=ephemeral, 2=blob-up, 3=blob-down) |
| `0x21` | `MsgStreamData` | Yes | Both | `StreamID[4] \|\| Flags[1] \|\| u32+Data` (`FIN=0x01`) |
| `0x22` | `MsgStreamWindow` | Yes | Both | `StreamID[4] \|\| CreditDelta[4]` |
| `0x23` | `MsgStreamReset` | Yes | Both | `StreamID[4] \|\| Code[2] \|\| u16+Reason` |

### 2.3 Composite Identity Keys & Signatures

- **Composite Public Key (`2,624 bytes`)**: `ML-DSA-87 PublicKey (2,592B) || Ed25519 PublicKey (32B)`.
- **Composite Private Key (`4,960 bytes`)**: `ML-DSA-87 PrivateKey (4,896B) || Ed25519 PrivateKey (64B)`.
- **Composite Signature (`4,691 bytes`)**: `ML-DSA-87 Signature (4,627B) || Ed25519 Signature (64B)`.
- **Domain Separation**:
  - `ML-DSA-87` uses FIPS 204 native context string `ctxLabel` (`SignTo(priv, msg, []byte(ctxLabel), false, dst)`).
  - `Ed25519` signs `ctxLabel || ":" || msg`.
  - Verification (`VerifyComposite`) succeeds **if and only if both `mldsa87.Verify` AND `ed25519.Verify` return true**.
- **`ServerKeyID`**: First 8 bytes of `SHA-384(server_composite_pub)`.

### 2.4 Initial Hybrid Mutual Authentication Handshake

1. **Client → Server (`MsgHelloInit`)**:
   - Generates fresh ephemeral `ECDH P-384` keypair, fresh ephemeral `ML-KEM-1024` decapsulation keypair, and 32-byte `ClientNonce`.
2. **Server Verification & Challenge (`MsgHelloChallenge`)**:
   - Enforces hot-path listener lease expiry (`now < grant.ExpiresAt`), global/tenant/listener/client source IP allowlists, per-IP and global handshake rate limits, clock skew (`|now - ClientTimestamp| <= MaxClockSkew`), tenant active status, client revocation status, **tenant match** (`client.TenantID == listener.TenantID`), and durable replay pre-check on `(client_id, client_nonce)`.
   - Bounds in-flight unauthenticated handshakes by `MaxPendingHandshakes` (default 512) with TTL `HandshakeTimeout` (default 15s). No durable session record is written until client authentication completes.
   - Validates `ClientP384Pub` and `ClientMLKEMEK`, encapsulates `ssPQ, serverMLKEMCT = ML-KEM-1024.Encapsulate(ClientMLKEMEK)`, computes `ssClassical = ECDH-P384(server_p384_priv, ClientP384Pub)`, and generates CSPRNG `SessionID[16]` and `ServerNonce[32]`.
   - Computes length-framed domain-separated SHA-384 transcript digest:
     - `H1 = SHA-384("conduit-cwp-v2-init-h1" || len+listenerID || len+tenantID || clientID || len+clientP384Pub || len+clientMLKEMEK || clientNonce || clientTS || len+serverP384Pub || len+serverMLKEMCT || serverNonce || sessionID)`
   - Signs `ServerSig = SignComposite(server_priv, "conduit-cwp-v2-server-sig", H1)`.
   - Derives keys via `HKDF-SHA384(ikm = ssPQ || ssClassical, salt = H1)`:
     - `c2s_key` (32B, `"conduit-cwp-v2-c2s-key"`), `c2s_iv` (12B, `"conduit-cwp-v2-c2s-iv"`),
     - `s2c_key` (32B, `"conduit-cwp-v2-s2c-key"`), `s2c_iv` (12B, `"conduit-cwp-v2-s2c-iv"`),
     - `resume_psk` (48B, `"conduit-cwp-v2-resume-psk"`), `resume_confirm` (48B, `"conduit-cwp-v2-resume-confirm"`).
3. **Client Verification & Finish (`MsgHelloFinish`)**:
   - Verifies `ServerKeyID == SHA-384(pinned_server_pub)[0:8]` and `VerifyComposite(pinned_server_pub, "conduit-cwp-v2-server-sig", H1, ServerSig)`.
   - Decapsulates `ssPQ = ML-KEM-1024.Decapsulate(ServerMLKEMCT)` and computes `ssClassical = ECDH-P384(client_p384_priv, ServerP384Pub)`, deriving `TrafficKeys` including `resume_confirm`.
   - Computes `H2 = SHA-384("conduit-cwp-v2-init-h2" || H1 || len+ServerSig || resume_confirm)` — binding key confirmation of the hybrid shared secret into the client signature.
   - Signs `ClientSig = SignComposite(client_priv, "conduit-cwp-v2-client-sig", H2)`.
4. **Server Completion (`MsgSessionReady`)**:
   - Atomically pops (deletes) the pending handshake state (single-use; prevents `MsgHelloFinish` replay).
   - Verifies `ClientSig` over `H2` against the client's registered composite public key.
   - Durably commits `(client_id, client_nonce, expires_at)` to the WAL replay log and commits the `SessionRecord` (`Epoch = 1`, `ResumePSK[48]`, `ExpiresAt`) to the WAL.
   - Replies with AES-256-GCM encrypted `MsgSessionReady` (`Epoch = 1`, `Seq = 1`).

### 2.5 Authenticated Hybrid Resumption & Epoch Rotation

Resumption combines **fresh ephemeral `ML-KEM-1024 + P-384` forward secrecy**, **mutual composite `ML-DSA-87 + Ed25519` signatures**, and the **persisted 384-bit `ResumePSK`** from the previous epoch:

- `HR1 = SHA-384("conduit-cwp-v2-resume-h1" || len+listenerID || len+tenantID || clientID || sessionID || nextEpoch || len+clientP384Pub || len+clientMLKEMEK || clientNonce || clientTS || lastTaskSeq || len+serverP384Pub || len+serverMLKEMCT || serverNonce || lastResultSeq)`
- `IKM = ssPQ || ssClassical || prior_resume_psk`, `salt = HR1` → `HKDF-SHA384` derives fresh directional keys/IVs, rotated `next_resume_psk` (48B), and `resume_confirm` (48B).
- `HR2 = SHA-384("conduit-cwp-v2-resume-h2" || HR1 || len+ServerSig || resume_confirm)`. Signing `HR2` cryptographically proves client private-key possession, fresh hybrid KEM decapsulation, and exact matching `prior_resume_psk` before the server advances `Epoch`.
- Server checks hot-path listener & session `ExpiresAt`, verifies `ResumeInit.Header.Epoch == current_epoch`, and on `MsgResumeFinish` atomically validates `expectedEpoch -> nextEpoch` in durable storage:
  - Concurrent racing resumes cannot both succeed (exactly one wins the CAS).
  - Any live socket bound to an earlier epoch is immediately closed (`ErrCodeEpochSuperseded`).
  - Any subsequent frame bearing an older `Epoch` is rejected and audited as a replay.
  - Unacknowledged tasks (`task.Seq > client.LastTaskSeq`) are redelivered cleanly.

### 2.6 Replay Protection & End-to-End Idempotency

- **Layer 1 (Handshake Replay)**: `(client_id, client_nonce)` is persisted in WAL + Snapshot for `2 * MaxClockSkew` (survives restarts). Timestamps outside `±MaxClockSkew` are rejected before allocating pending state. Pending handshake records are single-use.
- **Layer 2 (Wire Frame Replay)**:
  - Stream transports (`TCP`, `QUIC`) use a **1024-entry sliding anti-replay bitmap**. The two-tier outbound priority scheduler intentionally lets control/task frames pass bulk stream frames, so wire order can differ from `Seq` order; the receiver accepts each authenticated sequence number exactly once while rejecting duplicates and frames older than `maxSeq - 1023`.
  - Unordered/poll transports (`UDP`, `HTTPS`, `HTTP`, `DNS`) use a **64-entry sliding anti-replay bitmap** rejecting duplicates and packets older than `maxSeq - 63`.
  - `ReplayWindow.Check(seq)` executes prior to decryption; `ReplayWindow.Mark(seq)` executes **only after AES-256-GCM authentication succeeds**, preventing unauthenticated sequence-number spoofing from shifting the window. Epoch mismatches remain a hard replay failure independent of the sliding window.
- **Layer 3 (Stream & Restart Idempotency)**:
  - Control API `SubmitTask` accepts an optional `idempotency_key` deduplicated per session.
  - **Client Restart Persistence (`pkg/client`)**: `ResumableState` exports/restores not only session/epoch/PSK watermarks, but also `ExecutedTasks` (bounded cache of already-executed `TaskSeq -> CachedTaskResult`) and `PendingResults` (results executed locally but not yet acknowledged by the server), persisted atomically at `0600` (`SaveStateFile` / `LoadStateFile`). Across a client process crash/restart, `Resume()` flushes `PendingResults` and deduplicates redelivered `TaskPush` frames without re-executing tasks.
  - **Server Deduplication**: `TaskResult` is deduplicated by `(session_id, task_id)` against both active/retained tasks AND the pruned completed-task index (`PrunedTasks`), returning `MsgAck` cleanly without duplicating state.

### 2.7 Zero-Downtime Server Key Rotation (`keys.ring`)

The server identity key is a versioned keyring rather than a single `server.key` file:

- **Key States**: `pending` → `active` → `verify_only` → `public_only`. Every record carries `KeyID = hex(SHA-384(pub)[0:8])`, creation/activation/retirement timestamps, the composite public key, and (until retired) the `SecretBox`-sealed composite private key.
- **Three-Stage Rotation**:
  1. `StageServerKey()` generates `K2` as `pending` and creates a `KeyTransition` attestation signed by active `K1` with context `"conduit-key-rotate-v2"`.
  2. `PromoteServerKey(K2)` makes `K2` active and `K1` `verify_only`, persisting `keys.ring` atomically (temp + `fsync` + `rename`).
  3. `RetireServerKey(K1)` zeroes and removes `K1`'s private key while retaining `K1.PublicKey` forever as `public_only`.
- **In-Band Client Pinning**: When a pending/newly active key exists, the server delivers encrypted `MsgKeyUpdate` on `SessionReady`/heartbeat. Clients verify the transition against their currently trusted key and persist all trusted keys in `ResumableState` (`0600`). During the `verify_only` grace window, clients that still hint `K1` are authenticated with `K1` and immediately receive `MsgKeyUpdate(K2)`.
- **Audit Continuity**: Promotion emits a cross-signed audit bridge checkpoint (`K1` signs an anchor referencing `K2.KeyID`; `K2` signs the next anchor). Retiring a private key therefore never breaks `VerifyAuditChain` from genesis across arbitrary rotations. Existing single-key `server.key` files migrate automatically on first open without changing identity.

### 2.8 Multiplexed Flow-Controlled Streams & Resumable Blobs

`CWP/2` sessions carry two traffic classes over the same encrypted channel:

- **Durable tasks** (`MsgTaskPush`/`MsgTaskResult`) are WAL-persisted and idempotent.
- **Ephemeral streams** (`MsgStreamOpen`/`MsgStreamData`/`MsgStreamWindow`/`MsgStreamReset`) are never written to the WAL, so PTY keystrokes, port forwards, SOCKS traffic, and bulk blobs cause zero disk amplification.

Stream semantics:

- **Kinds**: `1=ephemeral` (PTY/TCP-forward/SOCKS), `2=blob-up`, `3=blob-down`. Stream IDs are odd for client-initiated and even for server-initiated streams.
- **Credit Flow Control**: Each stream starts with an `InitialWindow`; senders block (or honor `context`) at zero credit; receivers return `MsgStreamWindow` credit only after the application reads bytes. A stalled bulk stream cannot starve sibling streams or control/task frames.
- **Hard Bounds**: `MaxStreamsPerSession` (16), `MaxStreamWindowBytes` (256 KiB), `MaxStreamChunkBytes` (32 KiB), and `MaxStreamBufferBytesPerSession` (2 MiB) are enforced before allocation. Excess streams are reset with `ErrCodeBackpressure`.
- **Two-Tier Priority Scheduler**: TCP/QUIC sinks drain `highPrioCh` (handshake, ACKs, heartbeats, tasks, stream control) before `streamDataCh` (bulk `MsgStreamData`), so a large transfer cannot delay task delivery.
- **Resumable SHA-384 Blobs**: `SendBlob`/`ReceiveBlobToFile` persist the durable byte offset and expected SHA-384 digest in `MsgStreamOpen`. After a reconnect and epoch bump, a new stream resumes at that offset; the receiver hashes the complete file from byte 0 and rejects any digest mismatch.

---

## 3. Transport Encapsulation & Accounting

All multiplexed shared-socket transports (`https`, `http`, `dns` TCP) enforce **two-stage connection accounting**:
1. **Stage 1 (`AcquireGlobal`)**: Immediately on `Accept()`, checks `MaxTotalConnections`.
2. **Stage 2 (`AcquireScoped`)**: Immediately after route resolution (SNI/Host for HTTPS/HTTP, first DNS query zone for DNS-TCP), enforces `MaxConnectionsPerListener` and `MaxConnectionsPerTenant` and rejects excess connections cleanly before handing traffic to the session manager.

### 3.1 TCP (`tcp`)
- Direct length-prefixed `CWP/2` binary frames over a persistent TCP stream.
- Dedicated per-listener socket accounting on `Accept()`.
- Bounded per-connection outbound queue (`MaxOutboundFramesPerConn`) + `WriteTimeout`; stalled slow-read clients are dropped without blocking sibling sessions while their durable session remains resumable.

### 3.2 UDP (`udp`) with Bounded Multi-Fragment Framing
- Because `CWP/2` hybrid handshakes (~6.5 KiB `HelloChallenge`, ~4.7 KiB `HelloFinish`) and large task payloads exceed a single 1400-byte MTU datagram, UDP supports transparent application-layer fragmentation:
  - Frames `<= MaxUDPPacketBytes` (default 1400B) are transmitted raw with zero framing overhead.
  - Larger frames are split into up to `MaxUDPFrags` (128) datagrams prefixed with a **14-byte `"CF"` fragment header**:
    `Magic("CF", 2B) || MsgID(uint32 BE) || FragIdx(uint16 BE) || TotalFrags(uint16 BE) || TotalLen(uint32 BE) || FragmentBytes`.
  - Incoming fragments are reassembled in `UDPReassembler` scoped by `listenerID|remoteIP` and strictly bounded by `MaxUDPReassemblyEntries`, `MaxUDPReassemblyBytes`, `MaxFrameBytes`, and `UDPReassemblyTTL`.
  - Oversized or inconsistent fragments are dropped immediately; client retries handshake/result exchanges on datagram loss.
- **Selective-Repeat `"CF/2"` SACK**: Reassembly tracks a 128-bit receive bitmap and emits a fixed **24-byte `"CA"` control datagram**:
    `Magic("CA", 2B) || MsgID(uint32 BE) || TotalFrags(uint16 BE) || ReceivedMask(16B)`.
  - The sender retains fragments briefly (bounded by reassembly TTL and memory caps) and retransmits only indices whose bitmap bit is 0, instead of restarting the whole frame.
  - **Zero unsolicited amplification**: a SACK is emitted only for an already-known in-progress multi-fragment message from that peer. Unknown/spoofed peers receive no response at all, and SACK emission is rate-bounded per source.

### 3.3 HTTPS (`https`)
- **TLS 1.3 Only, Hybrid PQ Groups Only**: `MinVersion: tls.VersionTLS13`, server `CurvePreferences: [tls.SecP384r1MLKEM1024, tls.X25519MLKEM768]`. Classical-only clients (e.g. `X25519` or `P-256`/`P-384` without ML-KEM) are deterministically rejected at the TLS handshake. The reference Conduit client requests `SecP384r1MLKEM1024` first.
- **Certificate Lifecycle**: Self-signed certificates use **ECDSA P-384** (`elliptic.P384()`). Embedders may supply custom certificate loading (e.g., ACME/PKI) via `Config.ExternalGetCertificate`, which is consulted before per-grant PEM certs.
- **Multiplexing & Domain-Fronting Defense**: Shared `(BindAddr, Port)` sockets route via TLS SNI (`GetCertificate`) and HTTP `Host`. If SNI is present, the resolved SNI listener ID MUST equal the resolved HTTP `Host` listener ID, or `421 Misdirected Request` is returned.
- **Endpoint**: `POST /cwp/v2/exchange[?wait_ms=N]` (`Content-Type: application/octet-stream`), carrying 1..32 concatenated `CWP/2` frames and returning concatenated reply frames.
- **Long-Poll Caps**: Concurrent `wait_ms` polls are bounded by `MaxConcurrentHTTPSPollsTotal` and `MaxConcurrentHTTPSPollsPerTenant` (excess returns `429 Too Many Requests`).
- Zero control plane paths exist on callback listeners.

### 3.4 Plaintext HTTP (`http`) & Embedded Handler (`HTTPHandler()`)
- Intended exclusively for trusted reverse-proxy / TLS-terminating host ingress.
- Listener creation rejects non-loopback `BindAddr` unless explicitly permitted by operator configuration.
- **Verified Peer IP Propagation**:
  - **In-process embedding (`Backend.HTTPHandler()`)**: Callers pass the verified client IP via `listener.WithVerifiedPeerIP(req.Context(), peerIP)` on the Go `context.Context` — never trusting user-supplied HTTP headers.
  - **Loopback reverse-proxy (`ListenerSpec.TrustedProxyCIDRs`)**: Only when the immediate TCP peer IP falls inside `TrustedProxyCIDRs` does Conduit extract the client IP from `X-Real-Ip` or the rightmost untrusted `X-Forwarded-For` hop; spoofed headers from untrusted peers are ignored.

### 3.5 Authoritative DNS (`dns`: `both` | `udp` | `tcp`, port 53 capable)
- Full authoritative RFC 1035 / RFC 2308 / RFC 6891 responder over UDP and RFC 1035 §4.2.2 2-byte-length-framed TCP, supporting real delegated zones through recursive resolvers (verified end-to-end through **Unbound** and **BIND 9**):
  - **Zone Authority (`AA=1`)**: Each DNS listener carries `DNSAuthoritativeNS` (default `ns1.<zone>`) and `DNSGlueIPs` (default bind IP if non-unspecified).
  - **Authoritative Queries**:
    - Zone apex `SOA` → Answer `SOA` (`mname=ns`, `rname=hostmaster.<zone>`, `minimum=0`).
    - Zone apex `NS` → Answer `NS` + Additional glue `A`/`AAAA` when in-bailiwick.
    - Glue host `A`/`AAAA` → Answer `A`/`AAAA` (or NODATA + Authority `SOA` for the other address family).
    - Non-`TXT` queries under the zone (e.g., `A`, `AAAA`, `MX`, qname-minimisation probes) → `NOERROR` NODATA with RFC 2308 Authority `SOA` (`TTL=0`, `MINIMUM=0`) so recursive resolvers never cache negative poisoning or emit bogus `NXDOMAIN`.
    - Out-of-zone queries → `REFUSED`.
  - **RFC 6891 EDNS0 & 0x20 Case Preservation**:
    - Parses client `OPT` pseudo-RR; responds with `RCode=BADVERS (16)` + OPT for EDNS version > 0; advertises `1232`-byte UDP payload in OPT on valid EDNS0 queries.
    - Echoes the exact raw Question section (`RawQSec`), preserving RFC 4343 / `use-caps-for-id` (0x20) case randomization required by strict recursive resolvers.
  - **CWP/2 Tunneling over `TXT` (`TTL=0`)**:
    - Outgoing client `CWP/2` frames are split to fit the remaining QNAME budget (<= 253 bytes, <= 63 bytes per label) using lowercase Base32hex (RFC 4648): `<hdr_b32hex>.<data_lbl_0>...<zone>` with a 10-byte chunk header `[Kind:1][MsgID:4][ChunkIdx:2][TotalChunks:2][DataLabelCount:1]`.
    - Server responses encode a 9-byte envelope `[Status:1][RespID:4][ChunkIdx:2][TotalChunks:2][ChunkBytes...]` using Base64url split across `<=255`-byte TXT character strings.
    - Adaptive response chunking: `150B` raw for non-EDNS 512B UDP, `540B` raw for EDNS0 1232B UDP, `2200B` raw for DNS TCP. If a UDP response exceeds the client's UDP budget, the server sets `TC=1` (Truncated) so stub/recursive clients transparently retry over TCP.
    - **Idempotent `TC=1`→TCP / UDP Retries**: Completed first-chunk replies and final pull chunks are briefly cached (bounded by `MaxDNSReassemblyBytes`/`Entries` and short grace TTL) so recursive resolver `TC=1`→TCP retries and UDP retransmissions receive the identical chunk instead of missing an already-consumed buffer.
    - Strict QNAME parser rejects compression pointer loops (`>16` jumps or self-pointers), invalid label types, and names `>253` bytes.

### 3.6 QUIC (`quic`)
- **RFC 9000 Transport over Hybrid-PQ TLS 1.3**: `quic-go` is wired directly to Go's `crypto/tls.QUICConn`. `MinVersion: TLS 1.3`, `CurvePreferences: [tls.SecP384r1MLKEM1024, tls.X25519MLKEM768]`, ALPN `cwp/2`; classical-only `X25519` clients are rejected.
- **SNI-Multiplexed Shared UDP Sockets**: Multiple `quic` listeners share one `(BindAddr, Port)` using the same RFC 6125 hostname rules as `https` (`*`, `*.domain`, disjoint hostnames, external/per-grant certificates).
- **Collision Semantics**: `quic` claims `(udp, BindAddr, Port)` and collides symmetrically with `raw_udp` and `dns` on UDP, while remaining orthogonal to TCP (`https` on `tcp/443` and `quic` on `udp/443` coexist).
- **CWP/2 over QUIC Streams**: The first bidirectional QUIC stream carries length-prefixed `CWP/2` control/task frames through a push-capable transport sink. Multiplexed flow-controlled streams run inside the `CWP/2` session layer, preserving the same epoch/replay/lease semantics as TCP.
- **Admission & Accounting**: `CheckSourceAllowed`, bounded per-IP rate limiting, hot-path lease expiry, and two-stage `AcquireGlobal` + `AcquireScoped` per-listener/per-tenant connection quotas are enforced before session processing.

---

## 4. Listener Collision Semantics & Lease Ownership

### 4.1 Collision Engine (`pkg/collision`)

Each `ListenerGrant` decomposes into 1 or 2 L4 endpoints (`dns` with `dns_transport: "both"` atomically claims both UDP and TCP):

1. **L4 Protocol Orthogonality**: `TCP` and `UDP` NEVER collide (UDP/53 and TCP/53 coexist cleanly).
2. **Address Overlap (`IPV6_V6ONLY=1`)**: IPv6 sockets explicitly set `IPV6_V6ONLY=1`, keeping IPv4 (`0.0.0.0`) and IPv6 (`::`) orthogonal across macOS and Linux. Within a family, unspecified wildcards overlap every specific address; overlapping non-identical bind addresses on the same `(L4, Port)` always collide.
3. **Identical `(L4, BindAddr, Port)` Multiplexing**:
   - Different service kinds (`raw_tcp`, `https`, `http`, `dns` on TCP; `raw_udp`, `dns` on UDP) ALWAYS collide.
   - `raw_tcp` and `raw_udp` cannot be multiplexed.
   - `https` and `http` multiplex via hostname: `*` collides with everything; `*.domain` collides with `*`, `*.domain`, and any single-label `<lbl>.domain` (RFC 6125); disjoint hostnames share one OS socket.
   - `quic` uses the same hostname multiplexing rules on UDP.
   - `dns` multiplexes via hierarchical zone matching: `*` collides with everything; ancestor/descendant zones collide to prevent subdomain shadowing; disjoint zones share UDP and TCP sockets.
4. **Node-Scoped Grants (Multi-Node HA)**: `ListenerGrant.OwnerNodeID` scopes collision detection to a physical edge node. Grants with distinct non-empty `OwnerNodeID` values do not spuriously collide across nodes (allowing the same `BindAddr:Port` on different edges), while identical or empty `OwnerNodeID` grants collide exactly as on a single node.
5. **Atomicity**: Two-phase reservation (`ReserveListener` → OS bind → `CommitListener` / `AbortReservation`) serializes concurrent creations and rolls back OS sockets on any error with zero leaked state.

### 4.2 Formal Lease Ownership & Expiry Semantics

| Resource | Owner & Renewal Policy | Hot-Path Enforcement | Reaper Behavior |
|---|---|---|---|
| **Listener Lease** | Owned by the control plane / orchestrator (`POST /v1/listeners/{id}/renew`). Active client traffic does **not** implicitly extend listener leases. | Every handshake/resume and public admission checks `now < grant.ExpiresAt` immediately — traffic is rejected at the boundary even before the periodic reaper fires. | `ReapExpiredListeners` marks the grant expired and unbinds/removes its route. Tenant sessions remain durable in storage and can immediately `Resume()` over any other active listener of the same tenant. |
| **Session Lease** | Default **sliding lease** (`DefaultSessionLeaseTTL`, 24h): authenticated session activity extends `ExpiresAt` when `< 50%` of TTL remains. Set `Config.DisableSessionSlidingRenewal = true` for strict **fixed leases**. | `HandleFrame` (encrypted data & resume) and `SubmitTask` check `now < session.ExpiresAt` immediately — expired sessions are rejected and evicted even before the periodic reaper runs. | `ReapExpiredSessions` persists `SessionExpired`, deletes active runtime state, and immediately closes live transport sinks. |
| **Live Revocation / Tenant Disable** | Control plane `RevokeClient` / `DisableTenant`. | Immediately rejected on new handshakes, resumes, and task submissions. | Immediately closes all active transport connections belonging to the revoked client or disabled tenant (`ErrCodeSessionClosed`). |

---

## 5. Durable Storage, Encryption at Rest & Anchored Audit Format

Data directory (`0700`) files (`0600`):

- **`LOCK`**: Exclusive non-blocking advisory lock (`syscall.Flock(LOCK_EX|LOCK_NB)`) held for the lifetime of `storage.Store`. Prevents accidental split-brain multi-process access (`model.ErrAlreadyLocked`).
- **Optional Envelope Encryption at Rest (`StorageMasterKey`, 32 bytes)**:
  - `dek.ring` holds versioned 32-byte AES-256 **data-encryption keys (DEKs)**, each wrapped under the operator's **key-encryption key (KEK = `StorageMasterKey`)** using AES-256-GCM with AAD `conduit-kek-v2|<dek_id>`. The file is written `0600` via temp + `fsync` + atomic `rename`.
  - Sealed blobs use **`"CENC\x02"` envelope framing**:
    `Magic("CENC\x02", 5B) || DEK_ID(4B BE) || Nonce(12B CSPRNG) || Ciphertext || Tag(16B)` with AAD `conduit-at-rest-v2|<purpose>|<objectID>|<dek_id>`. Legacy Pass 2 `"CENC\x01"` blobs remain readable.
  - Protects `keys.ring` private keys, `SessionRecord.ResumePSK`, and `ListenerGrant.TLSKeyPEM`. Opening encrypted storage without a KEK, or with the wrong KEK, fails closed with `model.ErrKeyRequired`.
  - **Instant KEK Rotation**: `RotateKEK(newMasterKey)` re-wraps only `dek.ring` in $O(1)$ time without rewriting WAL/snapshots. `RekeyStorage(newMasterKey, rotateDEK=true)` additionally creates a fresh DEK generation and atomically compacts/re-seals `keys.ring`, `snapshot.dat`, and rotated `wal.log` before pruning retired DEKs.
  - In-memory secret buffers (`keys.ring` private keys, `ResumePSK`, `TLSKeyPEM`, DEKs, KEK) are zeroed on `Store.Close()`.
- **`keys.ring`** (replaces the Pass 2 `server.key`): Atomic versioned server keyring with `pending`/`active`/`verify_only`/`public_only` states, signed `KeyTransition` attestations, cross-signed audit bridge anchors, and automatic migration of an existing `server.key` on first open. See §2.7.
- **`wal.log`**: Append-only binary Write-Ahead Log:
  - File Header (8 bytes): `"CWAL\x00\x01\x00\x00"`.
  - Record Layout: `Magic("CREC", 4B) || LSN(uint64 BE) || Type(uint16 BE) || Flags(uint16 BE) || PayloadLen(uint32 BE) || Payload(N bytes) || CRC32C(uint32 BE)`.
  - Every commit calls `f.Sync()` before returning.
  - Torn trailing writes truncate cleanly to the last valid LSN (`WALTruncatedOnOpen == true`); mid-file corruption fails explicitly with `ErrCorruptStorage`.
- **`snapshot.dat`**: Atomic point-in-time state snapshot:
  - `Magic("CSNP\x00\x02\x00\x00", 8B) || LastLSN(uint64 BE) || PayloadLen(uint32 BE) || JSONPayload || SHA-384(48B)`.
  - Written via `snapshot.dat.tmp` → `fsync` → atomic `rename` → directory `fsync`, followed by atomic WAL rotation.
  - Enforces bounded completed-task retention (`MaxRetainedCompletedTasksPerSession`, `MaxRetainedCompletedBytes`) via FIFO pruning while recording pruned `(taskID -> sessionID)` markers in `PrunedTasks` so late duplicate results remain deduplicated.
- **Tamper-Evident, Rotated, PQ-Anchored Audit Log (`audit.log`, `audit.<first>-<last>.log`, `audit.anchor`)**:
  - Every record carries a **SHA-384** hash-chain link (`PrevHash` starting at 96 zero hex chars):
    `Hash = SHA-384(PrevHash|Seq|Timestamp|TenantID|Actor|Action|TargetType|TargetID|Outcome|Reason|RemoteAddr|sorted(Metadata))`.
  - **Bounded Memory & Rotation**: In-memory cache is capped at `MaxInMemoryAuditRecords` (default 4,096). Active `audit.log` automatically rotates to immutable `audit.<first>-<last>.log` segments upon exceeding `MaxAuditSegmentBytes` (default 16 MiB) or via `POST /v1/audit/rotate`.
  - **Streaming Disk Verification**: `VerifyAuditChainOnDisk()` verifies every segment from genesis (`Seq == 1`) through the live tail in `O(1)` RAM.
  - **PQ-Signed Chain-Head Anchoring (`audit.anchor`)**: On every rotation, compaction, clean shutdown, and explicit `AnchorAuditHead()`, Conduit signs `{ServerKeyID, Seq, Hash, Timestamp}` with the server's composite `ML-DSA-87 + Ed25519` key (`context: "conduit-audit-anchor-v2"`), atomically writes `audit.anchor`, and invokes `Config.AuditAnchorSink` (allowing operators to ship signed checkpoints to an external WORM store / SIEM).
  - **Truncation & Rollback Detection**: Verification cross-checks the disk chain against `audit.anchor` (catching silent truncation of `audit.log` or archived segments) and optionally against an externally pinned `AuditCheckpoint` (catching full-directory rollback attacks). Startup WAL-to-audit reconciliation refuses to heal missing tail records if a persisted `audit.anchor` already committed that sequence number.
  - **Per-Callback Audit Coverage (`Config.AuditTrafficMode`)**:
    - `"lifecycle"` (default): Audits all control plane mutations/failures, listener lifecycle/degraded recovery, source/rate/tenant rejections, handshakes, resumes, replay rejections, task submissions & completions, live revocations/expiries, and server shutdown. High-frequency established-session keepalives (`MsgHeartbeat`/`MsgAck`) are metered (`conduit_frames_received_total`/`sent_total`) rather than written to disk per packet.
    - `"verbose"`: Additionally emits audit records for accepted encrypted `MsgHeartbeat` and `MsgAck` traffic (for high-assurance forensic capture where higher disk I/O is acceptable).

---

## 6. Multi-Node HA State (`StateStore` + `RaftStore`)

The durable data plane is abstracted behind `storage.StateStore`:

- **Single Node (default)**: `*storage.Store` (WAL + `CSNP v2` snapshots + `flock`) implements `StateStore` directly with zero runtime overhead. The exclusive `LOCK` continues to prevent split-brain access to a local data directory.
- **Multi-Node HA (`pkg/storage/cluster`)**: `cluster.RaftStore` implements the same interface using embedded `hashicorp/raft` + `raft-boltdb/v2` with a deterministic FSM covering tenants, clients, node-scoped listener reservations/commits, `OwnerNodeID`-fenced epoch CAS, cross-node handshake replay nonces, tasks, and the server keyring.
  - **Authenticated Consensus Transport**: Raft replication and follower→leader write-forwarding RPCs use **mutual TLS 1.3 with hybrid-PQ key exchange** (`SecP384r1MLKEM1024`), authenticated by a shared cluster CA or pinned node certificates.
  - **Linearizable Fencing**: Every session mutation carries `OwnerNodeID` + `Epoch`. On failover, the new edge atomically bumps the epoch, fences the dead owner, and rejects replays of captured handshakes from other nodes. Reads use `VerifyLeader`/`Barrier` on security-critical paths (revocation, epoch CAS, replay checks).
  - **Cross-Edge Session Resumption**: A client can reconnect to any live edge; the epoch fence transfers ownership atomically, pending tasks continue without re-execution, and revoking a client on any node immediately evicts the live session cluster-wide.
  - **Node-Local Audit**: Each node keeps its own SHA-384 `audit.log` + PQ-signed `audit.anchor` + `AuditAnchorSink`, so edge throughput never serializes on a global audit chain. Raft snapshots are sealed under the node's `SecretBox`.
- **Cluster Events**: `OnEpochSuperseded`, `OnTaskEnqueued`, and `OnSessionEvicted` hints wake local push/poll sinks and close stale sockets immediately. Correctness never depends on event delivery; the epoch fence is authoritative.

---

## 7. Threat Model & Mitigations

### Trust Boundaries
1. **Local Control Plane** (`unix://` `0600` socket or loopback TCP + SHA-384 constant-time Bearer tokens scoped to `admin` or a single `tenant_id`). Completely isolated from public callback sockets.
2. **Public Callback Plane** (untrusted internet-facing TCP, UDP, HTTPS, DNS listeners, plus loopback-restricted HTTP for trusted reverse proxies). Zero control API endpoints exposed.
3. **Tenant Boundary**: Strict multi-tenant isolation enforced across control tokens, globally unique composite client keys, callback handshake & resume tenant checks, HTTPS SNI/Host agreement, shared-socket per-tenant/per-listener connection & HTTPS poll quotas, DNS/UDP reassembler keying, and per-tenant task/byte queues.

### Threats & Mitigations

| Threat | Mitigation |
|---|---|
| Harvest-now, decrypt-later (HNDL) & quantum key/signature breaks | `CWP/2` enforces hybrid `ML-KEM-1024 + P-384` forward secrecy + composite `ML-DSA-87 + Ed25519` signatures + `SHA-384`/`HKDF-SHA384`/`AES-256-GCM`; HTTPS enforces TLS 1.3 with hybrid PQ groups only (`SecP384r1MLKEM1024`, `X25519MLKEM768`); classical-only downgrade rejected |
| Unauthenticated control access or fail-open config | Non-loopback control binds rejected by default; Unix sockets `0600`; constant-time SHA-384 Bearer auth; invalid `GlobalSourceAllow` CIDRs refuse startup (`Config.Validate`) instead of failing open |
| Cross-tenant snooping, takeover, or shared-socket starvation | Tenant tokens scoped; client composite keys globally unique; callback handshake & resume verify `client.TenantID == listener.TenantID`; HTTPS enforces `SNI == Host` (`421`); two-stage `AcquireGlobal` + `AcquireScoped` enforces per-listener & per-tenant limits on shared HTTPS/HTTP/DNS-TCP sockets plus HTTPS poll caps |
| Spoofed `X-Forwarded-For` / `X-Real-Ip` bypassing source allowlists | Proxy headers ignored unless immediate TCP peer matches `TrustedProxyCIDRs`; embedded handler accepts verified peer IP only via `WithVerifiedPeerIP` context |
| Capture & replay (handshake, data frames, prior epochs, across restarts) | Clock skew check, single-use pending handshake state, WAL-backed durable nonce cache, per-epoch key rotation + strict epoch CAS, post-AEAD anti-replay window, client restart-safe `ExecutedTasks`/`PendingResults` state |
| Memory/CPU exhaustion (huge frames, UDP/DNS fragments, spoofed IPs, completed tasks, audit growth) | Pre-allocation header bounds; bounded `UDPReassembler` & DNS `Reassembler`; bounded-LRU per-IP limiter (`MaxTrackedSourceIPs`); FIFO completed-task pruning; bounded in-memory audit ring with segment rotation; `MaxPendingHandshakes` & global/per-session rate limits |
| Slow-read client or reconnect storm | Bounded per-TCP outbound queue + `WriteTimeout` drops stalled socket without losing session state; atomic epoch CAS immediately closes superseded sockets |
| DNS amplification, resolver caching bugs, or compression loops | Strict RFC 1035 parser rejecting pointer loops (>16 jumps); authoritative `SOA`/`NS`/glue + RFC 2308 negative `SOA` (`MINIMUM=0`) + EDNS0 (`1232B`, `BADVERS`) + 0x20 casing echo; `TXT` responses carry `TTL=0` and `TC=1`→TCP fallback |
| Crash mid-write, split-brain DataDir, disk secret theft, or audit truncation/rollback | Exclusive `flock` on `LOCK`; optional AES-256-GCM `SecretBox` at-rest encryption failing closed; `fsync` CRC32C WAL + torn-tail recovery; SHA-384 atomic snapshots; PQ-signed `audit.anchor` + `AuditAnchorSink` detecting tampering, truncation, and full-directory rollback |

### Residual Limits & Operational Assumptions
- **Independent Cryptographic Audit & FIPS Modules**: Formal compliance claims require independent review of `CWP/2` and execution on FIPS-validated crypto modules.
- **Privileged Ports (`< 1024`, e.g., 53 / 443)**: Binding privileged ports requires OS capability (`CAP_NET_BIND_SERVICE` on Linux or elevated privileges/`pf` on macOS). Unprivileged binds fail cleanly with atomic rollback.
- **External Anchor Storage**: `audit.anchor` on local disk detects accidental or partial log truncation, but detecting a full-directory rollback by an attacker with root filesystem write access requires persisting `AuditCheckpoint` records externally via `Config.AuditAnchorSink` (or scraping `GET /v1/audit/checkpoint`).
- **Clock Synchronization**: Client and server clocks must stay within `Limits.MaxClockSkew` (default ±5 minutes).
- **Single-Node Durable State by Default**: `*storage.Store` is designed for a single embedded or standalone node (enforced via `flock` on `LOCK`). Multi-node deployments must use the optional `cluster.RaftStore` (`-cluster-*` flags) rather than sharing a data directory; cluster security depends on protecting the cluster CA and node private keys.
