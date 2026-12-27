# Next-Gen Upgrade Plan — FaultVault v2.0.0 "Autonomous Zero-Trust Data Mesh"

> Status: **Planned** (this document is the implementation contract for the v2.0 upgrade)
> Baseline: `main` @ `77619d6` (v1.0.0, "Phase 4")
> Target: `v2.0.0`, backward-compatible with v1 data and all existing tests

---

## 1. Executive Summary

FaultVault v1.0.0 is a working 3-node fault-tolerant storage system (Flask + SQLite WAL + Redis + Reed-Solomon K=2/M=1 + AES-256-GCM + RBAC + hybrid ML). It is a strong *course project*, but it has structural limits that keep it from being a credible "next-gen" distributed storage engine:

- Files are stored as one monolithic blob with no deduplication, no chunk-level repair, and a write path that accepts an upload as "successful" even when only **1 of 3 shards** was stored (silent data loss risk).
- The Reed-Solomon decoder is a pure-Python byte loop (**measured 0.50s to reconstruct one 64KB chunk** with a single missing shard), which rules out chunked storage or real workloads.
- Security is demo-grade: anonymous requests default to `Admin`, API keys are hard-coded plaintext, coordinator→node traffic is unauthenticated, there is no audit trail, no key rotation, and no delete/GC.
- The "AI" layer is a good architecture (ensembling + incremental learning) but the models are ephemeral (retrained from synthetic data on every restart), threats are detected by a toy text classifier, anomalies are unexplained, and the hot-tiering loop is dead code (never invoked).
- Observability is hand-rolled counters with no latency histograms; the dashboard talks to `localhost:5200` directly from the browser and is XSS-prone.

**v2.0 upgrade in one line:** turn the monolithic 3-node demo into a **chunked, deduplicating, content-addressed storage engine with vectorized erasure coding, quorum writes, chunk-level self-healing, zero-trust service mesh security, tamper-evident auditing, MLOps-grade AI with drift detection and explainability, and a real-time analytics dashboard** — while keeping every v1 API, data file, and test working.

---

## 2. Baseline Assessment

### 2.1 Current architecture (verified from source)

| Service | Port | Responsibility | Key files |
|---|---|---|---|
| Coordinator | 5000 | REST API, AES-GCM envelope, RS sharding, SQLite metadata, health monitor/self-healing, RBAC, UI | `coordinator/app.py` (643 L), `security_ec.py` (238 L), `metrics.py` (51 L), `templates/index.html` (863 L) |
| Storage Node ×3 | 5100 (5101-5103 on host) | Shard store (disk + SQLite), SHA-256 verify, LRU RAM hot-tier, telemetry publisher | `node/app.py` (372 L) |
| AI Analyzer | 5200 | Redis pub/sub consumer (telemetry + security events), failure/latency/content ML, volumetric detector, alerts | `ai/analyzer.py` (371 L), `ai/models.py` (248 L) |
| Redis | 6379 | Pub/Sub + hot state (`node_health_status`, `blocked_ips`, `blocked_files`, `hot_files`, `system_alerts`) | `docker-compose*.yml` |

### 2.2 Verified facts (measured, not assumed)

1. Existing tests pass: `tests/test_enterprise_phase4.py` (4/4) and `ai/test_hybrid.py` (3/3).
2. `reedsolo` parity is **linear and coefficient-compatible**: the parity matrix for `(k,m)` derived from unit vectors reproduces `rs.encode()` output for any message length (checked `(2,1), (3,1), (3,2), (4,2)`). This allows a vectorized GF(256) implementation that is **byte-identical** to v1 shards.
3. Current RS performance on 64KB, `k=2,m=1`: **encode 0.08s, decode-with-1-missing 0.50s** → a 10MB chunked file with one node down would take ~80s to reconstruct. Unacceptable for v2.
4. Generic `(k,m)` currently works only up to a point via `reedsolo` erasures (tested `k=6,m=3` OK) but is O(bytes × codec init) and not used anywhere beyond `k=2,m=1`.
5. No `.dockerignore` files exist; `Dockerfile`s copy the entire service directory.

### 2.3 Gaps and bugs to fix in v2

| # | Issue | Location | Impact |
|---|---|---|---|
| B1 | Upload succeeds if **any ≥1 shard** is stored (`if not stored_nodes`), then marks file latest | `coordinator/app.py:385-391` | Unrecoverable file reported as 200 OK (data loss) |
| B2 | Recovery skips a node whenever `node_url in stored_nodes`, even if its disk was wiped; manual `/recover/<name>` hardcodes `:5100`; `node_idx` falls back to 0 silently | `coordinator/app.py:172, 228, 563` | Self-healing does not heal wiped nodes or partial-write gaps |
| B3 | RS decode is a per-byte Python loop | `coordinator/security_ec.py:129-134, 181-188` | 0.50s/64KB per reconstructed chunk |
| B4 | No dedup, no chunking, whole file in RAM (`f.read()`), no size cap | `coordinator/app.py:343` | Memory blow-up, 150% storage overhead on every copy/version |
| B5 | No delete endpoint; old versions and failed-write shards are never garbage-collected | `coordinator/app.py` | Unbounded storage leak |
| B6 | Anonymous = `Admin`; plaintext hard-coded API keys; admin routes (`/checkpoint`, `/recover`, `/retrain-ai`) unprotected; no key rotation | `security_ec.py:210-233`, `coordinator/app.py:102-114` | Zero-trust claim not backed by enforcement |
| B7 | Coordinator→node requests unsigned; node ports exposed with no auth; node filename unsanitized (`os.path.join(DATA_DIR, f"{file_id}_{filename}")`) | `node/app.py:147-155` | Spoofing, replay, path traversal |
| B8 | No audit trail of who did what | — | No forensics/compliance |
| B9 | Hot-tier promotion tracker `_track_and_promote_hot_file` is **never called** | `ai/analyzer.py:47-56, 171-185` | Intelligent RAM tiering never activates |
| B10 | `AccessAnomalyDetector.history` grows without bound (one list per IP forever) | `ai/models.py:213-228` | Memory leak / DoS vector |
| B11 | Models are synthetic-only and discarded on restart; no drift detection; no explanation for alerts | `ai/models.py`, `ai/models.py:236-239` | No MLOps story; alerts not actionable |
| B12 | Threat scan is a 1024-sample NB over a 10KB text sample; no binary/entropy/rule signals | `ai/models.py:127-194`, `coordinator/app.py:348` | Trivial bypass (e.g. ELF/ransomware note in ASCII) |
| B13 | Analyzer process **crashes at import** if Redis is unreachable (`connect_redis` raises after ~20s) | `ai/analyzer.py:22-35` | No graceful degradation |
| B14 | Metrics are counters only; no histograms/latency; `erasure_reconstructions_total` increments before reconstruction succeeds | `coordinator/metrics.py`, `coordinator/app.py:497-499` | Weak observability, misleading metrics |
| B15 | Dashboard calls `http://localhost:5200/clear-blocks` from the browser, injects alert strings via `innerHTML`, references undefined `res.replicas` | `index.html:623, 679, 784-795` | Broken remotely, XSS, wrong toast |
| B16 | RAM cache bounded only by item count, not bytes | `node/app.py:38` | OOM risk with large shards |
| B17 | No `FTS_DATA_DIR`, `PORT` env overrides → local/integration testing requires hard-coded `/data` and port 5100 | `coordinator/app.py:38`, `node/app.py:20` | Blocks automated end-to-end tests |

---

## 3. Goals, Non-Goals, Assumptions

### 3.1 Goals (v2.0)

1. **Storage Engine 2.0** — FastCDC chunking, content-addressed global deduplication (across files *and* versions), per-chunk AEAD encryption bound to the content hash, vectorized Reed-Solomon, quorum writes with alternate-node placement and rollback, chunk-level self-healing, delete + GC, online key rotation.
2. **Zero-Trust 2.0** — key ring with key IDs and rotation, hashed/env-configurable API keys + `Auditor` role + strict mode, HMAC-signed coordinator→node requests with replay protection, tamper-evident hash-chained audit log.
3. **AI 2.0** — multi-signal threat engine (rules + entropy + magic bytes + base64 deobfuscation + incremental ML), model registry with versioned artifacts and checksums, telemetry drift detection with optional auto-retrain, explainable anomalies, bounded volumetric detector, hot-tier fix, analyzer that degrades gracefully without Redis.
4. **Observability & API 2.0** — histogram-capable metrics registry, request latency telemetry, new analytics/stats/audit/events APIs, SSE live alerts.
5. **Dashboard 2.0** — full visual and functional refresh: storage analytics, dedup savings, audit chain viewer, AI drift/model panel, API-key-aware requests, XSS-safe rendering, real-time event toasts.
6. **Operational polish** — env-driven config, local-runnable tests with real node subprocesses, compose updates with optional Prometheus + Grafana profile, `.dockerignore`s, CI running the new pytest suite, docs and version `2.0.0`.

### 3.2 Non-goals (explicitly deferred, documented in "Future Work")

- Coordinator HA / Raft / leader election (single coordinator remains; metadata in SQLite).
- Streaming multipart uploads (v2 still buffers the file, but enforces a configurable `FTS_MAX_UPLOAD_BYTES` cap).
- S3-compatible gateway / client SDK / `fts-cli` client (only existing server CLIs remain).
- Multi-tenant per-tenant keys, mTLS certificates (HMAC shared-secret signing is the v2 primitive; mTLS is the natural next step).
- Cross-region replication / rack-aware placement (placement is node-list round-robin with failover).

### 3.3 Assumptions

- Stack stays **Flask + SQLite (WAL) + Redis + numpy/scikit-learn/cryptography/reedsolo**; no new mandatory services.
- Default cluster remains K=2 data + M=1 parity over ≥3 nodes (`DEFAULT_K=2, DEFAULT_M=1`), with `(k,m)` stored per chunk/manifest so larger K+M works when `K+M ≤ len(NODES)`.
- Existing default demo API keys (`admin-secret-key-99`, `writer-secret-key-55`, `reader-secret-key-11`) stay valid unless `FTS_API_KEYS` overrides them, so the current tests/dashboard keep working.
- Legacy v1 files in the `files` table remain readable, repairable, and deletable through the legacy code path.

---

## 4. Target Architecture

```text
                          ┌────────────────────────────────────────────────────┐
   Client / Dashboard ───▶│  Coordinator  (v2)                                 │
   (X-API-Key, optional    │  ├─ Zero-Trust: key ring, hashed keys, strict RBAC │
    strict mode)           │  ├─ Audit hash chain (SQLite, tamper-evident)      │
                          │  ├─ Storage Engine v2:                             │
                          │  │    FastCDC chunks → dedup (SHA-256 content ID)  │
                          │  │    per-chunk key HKDF(KEK_kid, chunk_hash)      │
                          │  │    AES-256-GCM (nonce, kid, AAD=hash+kid)        │
                          │  │    vectorized RS(k,m) → quorum placement        │
                          │  ├─ Self-healing monitor (chunk- and legacy-aware) │
                          │  ├─ Metrics + histograms, SSE /events, /stats      │
                          │  └─ Signed HTTP client (HMAC-SHA256)               │
                          └───────────┬──────────────────┬─────────────────────┘
                                      │ signed shard ops │ (store/get/delete shard)
                 ┌────────────────────▼──┐  ┌────────────▼──────────┐  ┌────────▼──────────────┐
                 │ Node 1 (5100)        │  │ Node 2                │  │ Node 3                │
                 │ HMAC verify + replay │  │ same                  │  │ same                  │
                 │ shard disk+SQLite    │  │                       │  │                       │
                 │ byte-bounded LRU RAM │  │                       │  │                       │
                 └──────────┬───────────┘  └──────────┬────────────┘  └──────────┬────────────┘
                            │ telemetry               │                         │
                            └──────────────┬──────────┴─────────────────────────┘
                                           ▼
                                   ┌───────────────┐
                                   │ Redis 7       │  Pub/Sub + hot state + drift/model info
                                   └───────┬───────┘
                                           ▼
        ┌───────────────────────────────────────────────────────────────────────┐
        │ AI Analyzer 2.0                                                        │
        │  ThreatEngine (rules + entropy + magic + deobfuscation + online ML)    │
        │  ModelRegistry (versioned joblib artifacts + checksums)                │
        │  DriftDetector → auto-retrain (optional), Explainable anomalies        │
        │  Bounded access anomaly detector, hot-tier promotion (fixed)           │
        └───────────────────────────────────────────────────────────────────────┘
```

---

## 5. Workstreams (Detailed Design)

### WS1 — Storage Engine v2 (`coordinator/chunker.py`, `coordinator/storage_engine.py`, `coordinator/security_ec.py`)

#### 5.1.1 Content-defined chunking (FastCDC-lite)

- Module: `coordinator/chunker.py`.
- Deterministic 256-entry `GEAR` table generated from a fixed seed (`random.Random(0xFA17).getrandbits(64)`), so chunk boundaries are reproducible across restarts.
- Algorithm: rolling hash `h = ((h << 1) + GEAR[b]) & 0xFFFF_FFFF_FFFF_FFFF`; after `min_size` bytes, cut when `(h & mask) == 0`; hard cut at `max_size`. Parameters (env-overridable): `FTS_CHUNK_MIN=16384`, `FTS_CHUNK_AVG=65536` (mask = `(1 << 16) - 1`), `FTS_CHUNK_MAX=262144`. Files smaller than `min` become a single chunk.
- API: `iter_chunks(data: bytes) -> Iterator[bytes]`, `chunk_bytes(data) -> list[bytes]`, `chunk_hash(chunk) -> str` (SHA-256 hex).
- Properties verified by tests: deterministic, reassembly equals input, insertion of bytes at the front only perturbs the first 1–2 chunks (shift-resistant dedup), each chunk within `[min, max]`.

#### 5.1.2 Content addressing, encryption, and dedup

- Content ID: `chunk_hash = SHA-256(plaintext_chunk)` hex. The `chunks` table is keyed by this hash → identical chunks across files/versions are stored once.
- Encryption per chunk (dedup-friendly + zero-trust):
  - Per-chunk key: `HKDF-SHA256(ikm=KEK_for_kid, salt=bytes.fromhex(chunk_hash), info=b"fts-chunk-v2")` → 32 bytes.
  - Random 12-byte nonce per stored chunk (stored in `chunks.nonce`, base64).
  - `ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad=bytes.fromhex(chunk_hash) + kid.encode())`.
  - Trade-off documented: dedup necessarily reveals *whether* a chunk exists (standard for deduplicating stores); confidentiality of content is preserved because only one ciphertext copy exists and keys are per-chunk.
- Key ring: see WS2. Each chunk row stores `kid`; the shard IDs embed a slugified `kid` (below), enabling atomic key rotation (5.1.7).
- Legacy fallback: if `FTS_DEDUP=0`, upload falls back to the v1 single-blob pipeline (`storage_engine='legacy'`). Default: enabled.

#### 5.1.3 Vectorized Reed-Solomon (`security_ec.py`)

Keep the public API and **exact v1 shard format**: `[4-byte big-endian data_len][chunk_size bytes]`, parity byte-identical to `reedsolo`.

- GF(256) tables: primitive polynomial `0x11d`, generator `2` (matches `reedsolo` defaults). `EXP` (512 entries), `LOG` (256 entries), built once at import.
- Parity matrix derivation (cached per `(k,m)` under lock): for each unit vector `e_i` of length `k`, call `rs.encode(e_i)` (numpy-independent, tiny) and take `A[j][i] = enc[k+j]`. Verified: because the code is linear, `parity_j = XOR_i gf_mul(A[j][i], data_i)` holds for any shard length.
- Encode (numpy):
  ```python
  data = [np.frombuffer(sh, dtype=np.uint8) for sh in data_shards]
  for j in range(m):
      out = np.zeros(chunk_size, dtype=np.uint8)
      for i in range(k):
          out ^= gf_mul_scalar_vec(A[j][i], data[i])   # EXP[LOG[v[nz]] + LOG[c]]
      parity[j] = out.tobytes()
  ```
- Erasure decode (numpy):
  - Generator matrix `G` is `(k+m) × k`: rows `0..k-1` = identity, rows `k..k+m-1` = `A`.
  - Choose any `k` available shard indices (prefer data shards first for zero work). Build `M = G[chosen]`, invert over GF(256) (Gauss–Jordan on Python ints, `k` is tiny). For each missing data shard `d_i`, `d_i = XOR_r gf_mul_scalar_vec(M_inv[i][r], shard[chosen[r]])`. Present data shards are used directly.
  - If > `k` shards are available and reconstruction/integrity check fails downstream, retry with a different `k`-subset, then fall back to `reedsolo`'s error-correcting decoder (handles unknown corruption). This preserves v1's error tolerance while staying fast in the normal erasure case.
- Expected speed-up: 50–150× on decode; target `< 0.02s` for 64KB `(2,1)` decode.
- Fallback: if numpy is unavailable, keep the existing pure-Python code path. Native XOR path (`HAS_REEDSOLO=False`, k=2,m=1) stays untouched.
- Note: `rs.decode(..., erase_pos=...)` in v1 only erased positions; new solver produces identical data for valid shards (tests assert byte equality with `reedsolo`).

#### 5.1.4 Shard identity, placement, and quorum writes

- v2 shard ID: `{chunk_hash}_{kid_slug}_s{idx}` (`kid_slug = re.sub(r'[^A-Za-z0-9_-]', '-', kid)`); colon-free and path-safe (tests run on Windows). Legacy shard ID `{file_id}_shard_{idx}` unchanged.
- Placement: for shard `idx`, candidate nodes = `NODES[idx % len(NODES):] + NODES[:idx % len(NODES)]` — i.e., preferred node first, rotate on failure. The actual node for each shard index is recorded as a JSON list in `chunks.nodes` (entries may be `""` when a shard could not be stored).
- **Quorum rule:** a chunk write succeeds only with **≥ k** shards stored. Upload fails (`503`) otherwise. Preferred target: all `k+m` shards for full redundancy.
- **Rollback:** chunks newly created by a failing upload are removed (shards deleted from nodes, row deleted); chunks that were dedup hits have their `refcount` decremented. For a dedup hit that is under-replicated (`len(stored) < k+m`), a later upload may opportunistically top up missing shards on healthy nodes and update the row (best-effort, logged).

#### 5.1.5 Upload flow (v2)

```text
POST /files
 1. Auth/RBAC (write), size cap check (413 if > FTS_MAX_UPLOAD_BYTES)
 2. AI threat scan handshake (unchanged protocol: publish upload event, wait ≤0.3s for blocked_files)
 3. raw = f.read(); whole-file SHA-256; logical_size
 4. chunks = chunker.chunk_bytes(raw)                       # content-defined
 5. for each chunk (unique hashes only):
      hash = sha256(chunk)
      with db tx: INSERT OR IGNORE INTO chunks(hash,...,refcount=1)
        if ignored -> it's a dedup hit: refcount += 1; continue
      ciphertext, nonce = encrypt_chunk(hash, chunk, active_kid)
      shards = shard_payload(ciphertext, k, m)              # vectorized
      upload shards in parallel (preferred node, then rotate); collect nodes[idx]
      if stored < k: rollback this chunk + all chunks created in this request -> 503
      UPDATE chunks SET nodes=?, nonce=?, kid=? WHERE chunk_hash=?
 6. manifest = {"v":2,"k":k,"m":m,"chunk_count":N,"chunks":[{"h":hash,"s":len}, ...]}
 7. DB tx: version bump, is_latest flip, INSERT files(..., manifest, storage_engine='chunked-v2',
           shards_info={"engine":"chunked-v2","k":k,"m":m,"chunks":N,"physical_bytes":...,
                        "dedup_hits":H,"dedup_saved_bytes":S})
 8. metrics: dedup_chunks_total, dedup_hits_total, dedup_bytes_saved_total, encryption_ops_total
 9. async clean-content feedback to AI (unchanged, but use configured AI_ANALYZER_URL)
10. response 200: existing keys + {engine, chunks, dedup_hits, dedup_saved_bytes, physical_bytes}
```
For files that are a single chunk (small files), the same path applies — legacy blob path is only for pre-v2 rows or `FTS_DEDUP=0`.

#### 5.1.6 Download flow (v2 + legacy)

- If `row.storage_engine == 'chunked-v2'` (or `manifest` non-empty):
  1. Parse manifest. For each chunk sequentially: fetch its shards in parallel from nodes recorded in the chunk row (skip shard if its node is known offline — fast path). Reconstruct with vectorized RS (retry logic 5.1.3), decrypt with chunk `kid`/nonce/AAD, verify `sha256(plaintext) == chunk_hash`. On metadata mismatch (e.g. concurrent rekey), re-read chunk row once and retry.
  2. Concatenate chunks; verify whole-file SHA-256 against `files.checksum`; return as attachment.
  3. Count `erasure_reconstructions_total` only **after** successful reconstruction of a chunk with missing shards.
- Else: legacy v1 path exactly as today (single-blob decrypt, RS reconstruct, SHA verify). Keep `nonce` column usage for legacy.
- Insufficient healthy shards for any chunk → `503 {"error": "File unavailable ...", "chunk": "<hash prefix>"}`.

#### 5.1.7 Key rotation (rekey) — online, zero-downtime

Because shard IDs embed the key ID, rotation never overwrites live data in place:

```text
POST /admin/keys/rotate    (Admin; optional body {"kid": "...", "secret": "hex|passphrase"})
  or POST /admin/rekey    (re-encrypt existing chunks with the already-active kid)
 1. If body given: keyring.add(kid, secret); keyring.set_active(kid)   (in-memory; env persists across restarts)
 2. For each chunk row where kid != active_kid (serialized by _rekey_lock):
      a. read old shards from row.nodes using old kid shard IDs; reconstruct old ciphertext
      b. decrypt with old kid + row.nonce -> plaintext; verify sha256 == chunk_hash
      c. encrypt with active kid -> new nonce, ciphertext; re-shard
      d. upload new shards under new IDs to same nodes (rotate on failure); require >= k
      e. atomic DB update of kid, nonce, nodes
      f. best-effort DELETE old shards (old shard IDs) from their nodes
      g. on any failure: leave row untouched, delete newly uploaded shards, record error
 3. Return {"rotated": n, "failed": [...], "active_kid": "..."}; audit event; metric key_rotations_total
```
- Readers snapshot `(kid, nonce, nodes)` from the row before fetching; if old shards are deleted mid-read, the retry re-reads the updated row and succeeds. Re-sharding uses `(k,m)` from the chunk row.
- Key ring env: `FTS_KEY_RING="k2:<64hex or passphrase>;k1:<...>"`, `FTS_ACTIVE_KID=k2`. Absent env → single key `k1 = SHA-256(ENTERPRISE_MASTER_KEY or DEFAULT_MASTER_KEY)` for full v1 compatibility.

#### 5.1.8 Delete, GC, and stats

- `DELETE /files/<file_id>` (permission `delete`):
  - Legacy row: delete shards from nodes (best effort, signed DELETE), delete row.
  - v2 row: in DB tx decrement `refcount` for each unique chunk in manifest; for chunks reaching 0, delete row and best-effort DELETE each shard from its node. Delete file row; if it was latest, promote the highest remaining version of that filename to `is_latest=1`.
  - Audit event, `files_deleted_total` metric.
- GC: reference-counted chunks are removed deterministically on delete, so no background GC is strictly required; add `POST /admin/gc` (Admin) that sweeps `chunks` rows with `refcount <= 0` and returns counts (idempotent cleanup after crashes).
- `GET /stats`: `{files_latest, versions, logical_bytes, physical_bytes, unique_chunks, dedup_ratio, dedup_saved_bytes, chunks_by_kid, node_shard_assignments: {node: count}, audit_entries, engine_breakdown}` — computed from `files` + `chunks` (+ `audit_log` count).

#### 5.1.9 Self-healing 2.0 (chunk- and legacy-aware)

Replace `_repair_file_shard_for_node` / `_do_recovery` with presence-verified repair:

```text
_do_recovery(node_url):
  A. v2 chunks:
     for each chunk row:
        nodes = json.loads(row.nodes)                     # per-shard-index node or ""
        assigned_idxs = [i for i,n in enumerate(nodes) if n == node_url]
        # 1) repaired node is assigned here: verify shard actually exists
        for i in assigned_idxs:
            if HEAD/GET node_url/store/{shard_id(row, i)} != 200:
                reconstruct chunk from other assigned shards (no decryption needed)
                re-shard, upload shard i to node_url; if ok -> metric self_healing_repairs_total
        # 2) chunk under-replicated (fewer than k+m assignments): fill first empty slot with node_url
        if len(nodes) < k+m (excluding "") and node_url not already assigned:
            reconstruct, upload to first empty slot, update row.nodes atomically
  B. legacy rows (manifest == ''):
     for each latest + historical row (all rows, so old versions heal too):
        for idx in range(k+m):
            if NODES[idx % len(NODES)] == node_url:
                if shard {file_id}_shard_{idx} missing on node_url:
                    reconstruct via legacy RS from peers, re-shard, upload, update files.nodes union
```
- Recovery triggers: health monitor `offline → online` transition (as today) **and** manual `POST /recover/<node_name>`; `/recover` resolves `<node_name>` by matching the hostname of any URL in `NODES` (or accepts a URL-encoded full node URL), fixing B2. `/status` exposes `recovering` list.
- Health monitor unchanged in cadence (10s startup delay, 15s interval), but queries `/health` (exempt from signing).

#### 5.1.10 Schema & migration

Migration runs in `init_db()` using the existing `PRAGMA table_info` pattern:

```sql
CREATE TABLE IF NOT EXISTS chunks (
    chunk_hash TEXT PRIMARY KEY,          -- SHA-256(plaintext chunk)
    size       INTEGER NOT NULL,          -- plaintext size
    k          INTEGER NOT NULL,
    m          INTEGER NOT NULL,
    kid        TEXT NOT NULL,             -- key id used for this chunk
    nonce      TEXT NOT NULL,             -- base64 12-byte GCM nonce
    nodes      TEXT NOT NULL,             -- JSON list, one entry per shard idx ("" = absent)
    refcount   INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chunks_kid ON chunks(kid);

ALTER TABLE files ADD COLUMN manifest       TEXT NOT NULL DEFAULT '';
ALTER TABLE files ADD COLUMN storage_engine TEXT NOT NULL DEFAULT 'legacy';
```
Existing rows automatically become `legacy` and remain serviceable. `shards_info` for v2 files holds engine metadata (above); `files.nodes` holds the union of node URLs (for the existing UI badge); `files.nonce` is empty for v2.

---

### WS2 — Zero-Trust 2.0 (`coordinator/security_ec.py`, `coordinator/audit.py`, `node/security.py`)

#### 5.2.1 Key ring (`KeyRing` class in `security_ec.py`)

- `KeyRing.from_env()`: parses `FTS_KEY_RING` (`kid:secret;...`; 64-hex = raw 32 bytes, anything else = SHA-256 passphrase), `FTS_ACTIVE_KID` (default: first listed). If unset: `{ "k1": SHA-256(ENTERPRISE_MASTER_KEY or DEFAULT_MASTER_KEY) }`, active `k1` → identical to v1's `MASTER_KEY_32`.
- Methods: `active_kid`, `get(kid)`, `add(kid, secret)`, `set_active(kid)`, `kids()` (never exposes key material), `derive_chunk_key(kid, chunk_hash) -> bytes` (HKDF-SHA256), thread-safe.
- v1 `encrypt_payload`/`decrypt_payload` signatures and behavior unchanged (default key = `MASTER_KEY_32`).
- New: `encrypt_chunk(kid, chunk_hash, plaintext) -> (ciphertext, nonce_b64)`, `decrypt_chunk(kid, chunk_hash, ciphertext, nonce_b64) -> bytes`.

#### 5.2.2 API keys, RBAC, strict mode

- Registry stores **only SHA-256 hashes** of keys: `{sha256(key_hex): role}`. Default demo keys remain hashed in code/env default; `FTS_API_KEYS="Admin:keyA,Writer:keyB,Reader:keyC,Auditor:keyD"` replaces defaults; `FTS_INCLUDE_DEMO_KEYS=0` disables defaults.
- `FTS_STRICT_AUTH` (read dynamically so tests can toggle): when truthy/`1`, missing key → `401 {"error": "API key required"}`; when unset/0, missing key → `Admin` (v1 UI compatibility, logged as `demo-mode`).
- Roles/permissions:
  - `Admin`: read, write, delete, audit, retrain, checkpoint, admin
  - `Writer`: read, write
  - `Reader`: read
  - `Auditor`: read, audit
- `authenticate_api_key(api_key)` returns `(is_valid, role, err)` (existing signature preserved; existing tests pass). `check_permission(role, perm)` unchanged.
- Route middleware mapping (in `before_request`):

| Route pattern | Method | Required permission |
|---|---|---|
| `/files`, `/files/*` | GET/HEAD | `read` |
| `/files`, `/files/*` | POST/PUT | `write` |
| `/files/*` | DELETE | `delete` |
| `/checkpoint`, `/recover/*` | POST | `checkpoint` / `admin` |
| `/retrain-ai`, `/ai/*` | POST | `retrain` |
| `/clear-security-blocks`, `/admin/*` | any | `admin` |
| `/audit`, `/audit/verify` | GET | `audit` |
| `/`, `/status`, `/node-status`, `/ai-status`, `/stats`, `/health`, `/metrics`, `/events`, `/auth/whoami` | GET | public (read-only telemetry) |

  Auth failures increment `auth_failures_total`, append audit event (actor `anonymous`, action `auth_denied`), return 401/403. IP blacklist check stays first.
- `GET /auth/whoami` → `{role, strict, key_present}` (public, no secrets).
- New admin endpoint `POST /clear-security-blocks` proxies to `AI_ANALYZER_URL` (default `http://ai-analyzer:5200/clear-blocks`), fixing browser-side localhost call.

#### 5.2.3 Signed service-to-service requests (coordinator → node)

- Shared secret: `FTS_CLUSTER_SECRET` (enabled when non-empty; compose sets it for coordinator + nodes via env interpolation).
- Canonical string: `"{METHOD}\n{path}\n{timestamp}\n{sha256_hex(body)}"`; headers:
  - `X-FTS-Timestamp`: Unix seconds (reject if skew > `FTS_AUTH_SKEW` default 300s)
  - `X-FTS-Nonce`: random hex (node keeps a bounded, TTL-pruned replay cache; duplicates rejected)
  - `X-FTS-Signature`: `hex(HMAC-SHA256(secret, canonical + "\n" + nonce))`
- Coordinator: `SignedHttpClient` wraps `requests.Session` and signs every node call (works with multipart bodies by passing the exact serialized body; for `files=`/`data=` requests build/prepare the request first, hash `prepared.body`, then send).
- Node (`node/security.py`): `before_request` verifies `/store*`, `/checkpoint`; exempts `/health`, `/metrics`. Uses `request.get_data(cache=True)`; compares with `hmac.compare_digest`. Rejections → 401 + `node_auth_failures_total`.
- If `FTS_CLUSTER_SECRET` is unset on both sides, behavior is v1 (no enforcement) — noted as demo mode.

#### 5.2.4 Tamper-evident audit log (`coordinator/audit.py`)

- Table `audit_log(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts, actor, role, action, resource, detail, ip, prev_hash, entry_hash)`.
- Genesis `prev_hash = "0"*64`. `entry_hash = SHA-256(prev_hash + "|" + ts + "|" + actor + "|" + role + "|" + action + "|" + resource + "|" + detail + "|" + ip)`.
- `AuditLog(db_path, lock).append(actor, role, action, resource, detail, ip)` serialized by lock (single writer), `recent(limit, offset)`, `verify() -> {valid, entries, broken_at?, head_hash}` recomputing the chain; detects update/delete/reorder (deletion mid-chain breaks prev_hash linkage; truncation from the tail is detectable by exposing `head_hash`/entry count via metrics — documented).
- Recorded actions: `upload`, `download`, `download_denied`, `delete`, `auth_denied`, `rate_blocked`, `checkpoint`, `recover_started`, `recover_completed`, `retrain`, `clear_blocks`, `key_added`, `key_rekey`, `gc`, `audit_verify`.
- Endpoints: `GET /audit?limit=50&offset=0` (newest first, includes `prev_hash`, `entry_hash` prefixes and verify head), `GET /audit/verify`.
- Metric `audit_entries_total`.

---

### WS3 — AI 2.0 (`ai/threat_engine.py`, `ai/mlops.py`, `ai/models.py`, `ai/analyzer.py`)

#### 5.3.1 Multi-signal threat engine (`ai/threat_engine.py`)

`ThreatAnalyzer.analyze(content: str, filename: str|None) -> {"malicious": bool, "risk_score": float, "reasons": [...], "signals": {...}}`.

Signals combined with noisy-OR (`score = 1 - Π(1 - w_i)`), threshold `FTS_THREAT_THRESHOLD` default `0.6`:

| Signal | Weight | Notes |
|---|---|---|
| Explicit baseline markers (`suspicious_pattern_type`, `flagged_unsafe_pattern`) | 1.0 | preserves existing test expectations |
| Curated regex rule set: SQLi (`union select`, `'; drop table`, `or 1=1`), XSS (`<script`, `onerror=`, `javascript:`), command injection (`; rm -rf`, `curl ... | sh`), reverse shell (`/dev/tcp/`, `nc -e`, `bash -i`), powershell `-enc`/`frombase64string`, ransomware notes (`your files have been encrypted`, `decrypt ... bitcoin`), webshell markers (`eval($_POST`, `base64_decode(`) | 0.65–0.9 | each hit adds a reason with matched excerpt (escaped/truncated) |
| Executable/active magic bytes (`\x7fELF`, `MZ` + PE header, Mach-O `FEEDFACE/FACEBEEF`, PDF with `/JavaScript` or `/Launch`) | 0.75 (PDF-JS 0.6) | content is passed as latin-1/utf-8 lossy string; coordinator sends a base64 sample too (see below) |
| Base64 deobfuscation: decode candidate long base64 runs, run rule set on decoded text | 0.9 × rule weight | catches obfuscated payloads |
| Shannon entropy > 7.6 on binary-ish samples | 0.35 | never blocks alone; boosts when combined |
| Online ML classifier (`security_classifier.scan_content`) predicts suspicious | `0.5 + 0.5*confidence` | keeps incremental learning central; clean predictions add 0 |
| Suspicious filename heuristics (double extension e.g. `.pdf.exe` with mismatched magic) | 0.4 | optional, additive |

- Coordinator upload event adds `content_b64` (first 10KB raw bytes) alongside existing `content` (decoded text) so binary signatures/entropy are visible to the engine.
- `analyzer.handle_security_event(upload)` calls `threat_analyzer.analyze(...)`; on malicious → `SADD blocked_files`, alert includes `risk_score`, `reasons`, `signals` (explainable). Decision protocol (0.3s wait for `blocked_files`) is unchanged.
- `POST /analyze` endpoint for ad-hoc analysis (diagnostics/tests).

#### 5.3.2 Model registry (`ai/mlops.py`)

- `ModelRegistry(root_dir)`:
  - Layout: `<root>/<name>/v0001.joblib`, `v0001.meta.json` (`version, name, created_at, sha256, records_used, metrics, notes`); next version = max+1.
  - `save(name, payload, metadata) -> meta`, `load_latest(name) -> (payload, meta) | (None, None)`, `load(name, version)`, `list() -> list[meta]`; checksum verified on load; corrupted artifact rejected gracefully.
  - Uses `joblib` (installed with scikit-learn).
- Root dir: `FTS_MODEL_DIR` default `/data/models` (inside `ai_data` volume); if not writable, falls back to `<tempdir>/fts_models` and logs (so tests/dev imports never fail).
- Analyzer startup (`_restore_models()`): try loading latest `failure_local`, `latency_local`, `content_classifier`; if absent, save the freshly trained baselines as v1. Replaces `failure_predictor.local_model`, `latency_predictor.local_model`, `security_classifier.classifier` under their locks. Registry summary is pushed to Redis `model_registry` (JSON) on startup and after every save.
- `/retrain` calls shared `retrain_models()`:
  - Fit local failure + latency models (existing logic, refactored out of route), compute holdout metrics (anomaly rate on synthetic baseline, latency MAE on synthetic holdout), save registry versions, publish alert, update Redis, audit via coordinator, return `{status, records_used, versions: {...}, metrics: {...}}`.
- `/models` → `{models: [...], restored: bool}`; `/feedback` triggers classifier snapshot save every `FTS_CLASSIFIER_SNAPSHOT_EVERY=25` successful updates (versioned, with `samples_since_baseline`).

#### 5.3.3 Drift detection & auto-retrain

- `FailurePredictor` stores `self.baseline_stats = {"cpu": {mean, std}, ...}` computed from the global baseline training matrix (and guards it for concurrency).
- Drift (in analyzer, on telemetry window = last 60 records overall, evaluated every 12 telemetry messages or when window changes by ≥12 records):
  - Per feature: `z_f = |mean_window - mean_baseline| / (std_baseline + 1e-9)`; `drift_index = max_f z_f`; `drifted = drift_index > FTS_DRIFT_THRESHOLD (default 1.0)`.
  - Result `{drift_index, drifted, threshold, window, features: {...}, evaluated_at}` stored in Redis `model_drift` (JSON) and in-memory `last_drift`; alert on transition into drift (cooldown 5 min).
  - `FTS_AUTO_RETRAIN=1` (default off in dev, on in prod compose? keep off by default, document): when drifted and last retrain > 300s old → call `retrain_models()` automatically and alert `auto_retrain`.
  - Endpoint `GET /drift`; Prometheus gauges `fts_ai_drift_index`, `fts_ai_drifted`, `fts_ai_model_version{model=...}`.

#### 5.3.4 Explainable anomalies

- `FailurePredictor.explain(cpu, ram, disk, latency)` returns:
  ```json
  {"is_anomaly": true, "score": -0.71, "threshold": -0.62,
   "features": {"cpu": {"value": 99, "z": 4.18, "baseline_mean": 32.5, "baseline_std": 15.9},
                "ram": {...}, "disk": {...}, "latency": {...}},
   "top_drivers": [{"feature": "cpu", "z": 4.18}, ...]}
  ```
- `health_anomaly` alert payload gains `explanation` (top 3 drivers + z-scores) so the dashboard shows *why* a node was marked degraded. `predict_anomaly` behavior unchanged (existing tests).

#### 5.3.5 Access anomaly detector 2.0

- `AccessAnomalyDetector` uses an `OrderedDict` LRU capped at `FTS_RATE_MAX_IPS=10000`; prunes stale IPs (no events in window) during each check when over a soft threshold; window/threshold configurable via env (`FTS_RATE_WINDOW=10`, `FTS_RATE_THRESHOLD=15`) with unchanged defaults/semantics (`count > threshold`). `record_and_check` alias preserved.

#### 5.3.6 Hot-tier promotion fix + analyzer resilience

- Call `_track_and_promote_hot_file(file_id)` from `handle_security_event` when `event_type == "access"` and `action == "download"` (fixes B9). Keep `HOT_TIER_THRESHOLD = 3`.
- Analyzer Redis handling: at import, single fast connection attempt (no 20s blocking loops, no crash); `subscriber` background thread reconnects with backoff when client is `None` or connection drops (`run_subscriber` re-fetches client). Guard every `redis_client` use; `/health` reports `redis_connected`; Flask server starts regardless. Publish helpers no-op when disconnected.
- Replace list `pop(0)` with `collections.deque(maxlen=500)` for `metrics_log`/`alerts_log` (lock kept).
- `app.run(..., threaded=True)`.

#### 5.3.7 New AI endpoints & metrics

- `POST /analyze`, `GET /models`, `GET /drift`; `/retrain` response extended (backward-compatible keys); `/status` includes `drift`, `models`, `redis_connected`.
- `/metrics`: existing 4 metrics + `fts_ai_drift_index`, `fts_ai_drifted`, `fts_ai_model_version{model=...}`, `fts_ai_threat_blocks_total`, `fts_ai_feedback_total`, `fts_ai_hot_tier_promotions_total`, `fts_ai_alerts_total` (kept).

---

### WS4 — Observable API & Metrics 2.0

#### 5.4.1 Metrics registry v2 (`coordinator/metrics.py`)

- Keep `inc`, `set`, `generate_prometheus_exposition` output format for all existing counters (existing test asserts exact lines).
- Add `observe(name, value, buckets=None)` storing `count`, `sum`, per-bucket counts; exposition adds:
  ```
  # HELP fts_<name> ...
  # TYPE fts_<name> histogram
  fts_<name>_bucket{service="coordinator",le="0.005"} N
  ...
  fts_<name>_bucket{service="coordinator",le="+Inf"} N
  fts_<name>_sum{service="coordinator"} X
  fts_<name>_count{service="coordinator"} N
  ```
- New counters/gauges: `files_deleted_total`, `dedup_chunks_total`, `dedup_hits_total`, `dedup_bytes_saved_total`, `quorum_write_failures_total`, `self_healing_repairs_total`, `auth_failures_total`, `audit_entries_total`, `key_rotations_total`, `rekey_failures_total`, `chunk_reconstructions_total` (keep `erasure_reconstructions_total` for legacy + chunk), `active_nodes_count`, `chunks_total`, `chunk_kid_info{kid=...}`? (avoid dynamic labels in simple registry; expose `auth_strict_mode` gauge 0/1).
- Coordinator `before_request`/`after_request` records `http_request_duration_seconds` histogram (buckets `[0.005,0.01,0.025,0.05,0.1,0.25,0.5,1,2.5,5,10]`) and existing `http_requests_total`.

#### 5.4.2 Coordinator route additions/changes (`coordinator/app.py`)

| Route | Method | Auth perm | Purpose |
|---|---|---|---|
| `/files` | GET | read | JSON list of files (latest by default, `?all=1` for all versions) |
| `/files` | POST | write | v2 chunked upload pipeline (response extended) |
| `/files/<id>` | GET | read | chunked/legacy download |
| `/files/<id>` | DELETE | delete | delete version + refcount GC + promote latest |
| `/files/<id>/versions` | GET | read | unchanged |
| `/stats` | GET | public | storage/dedup/engine/audit analytics |
| `/audit` | GET | audit | recent audit entries (limit/offset) |
| `/audit/verify` | POST or GET | audit | verify hash chain (record event on POST) |
| `/auth/whoami` | GET | public | current role / strict mode |
| `/admin/rekey` | POST | admin | re-encrypt chunks to active kid |
| `/admin/keys/rotate` | POST | admin | add key + set active + rekey |
| `/admin/keys` | GET | admin | list key IDs (no material) + active kid |
| `/admin/gc` | POST | admin | sweep refcount<=0 chunks |
| `/clear-security-blocks` | POST | admin | proxy to analyzer `/clear-blocks` |
| `/events` | GET | public | SSE stream (Redis `alerts_channel` → `event: alert`; heartbeat every 15s; works without Redis) |
| `/ai-status` | GET | public | existing + `drift`, `models` |
| `/retrain-ai` | POST | retrain | proxy, audit |
| `/recover/<node>` | POST | admin | resolve hostname/URL against `NODES`, audit |
| `/checkpoint` | POST | checkpoint | signed node calls, audit |
| `/status` | GET | public | existing + `recovering`, `engine` summary |

- Error semantics: 401 auth, 403 permission, 404 missing, 409/503 unreachable quorum (`quorum_write_failures_total`), 413 upload too large.

#### 5.4.3 Node 2.0 (`node/app.py`, `node/security.py`)

- Env overrides: `FTS_DATA_DIR` (default `/data`), `PORT` (default `5100`), `FTS_CLUSTER_SECRET`, `FTS_DISABLE_BACKGROUND`.
- `DELETE /store/<file_id>` (signed): remove file, DB row, RAM cache entry; idempotent `200`.
- Sanitize `file.filename` (`os.path.basename`, allow `[A-Za-z0-9._-]`, fallback `shard`) — closes traversal (B7).
- RAM cache: add `MAX_RAM_CACHE_BYTES` (env, default 256MB) in addition to item cap; evict LRU until within both bounds. Cache-hit path unchanged.
- Auth middleware (WS2 5.2.3) with replay cache (max 4096 entries, prune expired).
- `/metrics`: existing metrics + `fts_node_ram_cache_bytes`, `fts_node_auth_failures_total`, `fts_node_shards_deleted_total`.
- Telemetry publisher: unchanged payload + `cache_items`/`cache_bytes` extras (AI tolerates extra keys).

---

### WS5 — Dashboard 2.0 (`coordinator/templates/index.html`)

Full rewrite (vanilla JS + CSS, no build step), retaining every v1 capability and fixing B15:

- **Visual system:** new design language — deep-space gradient background with subtle grid, glassmorphism cards, cyan/violet accent gradient, iconography via Font Awesome CDN (existing), Inter font, fully responsive (breakpoints at 1200/900/640), reduced-motion-friendly transitions.
- **Header:** FaultVault v2.0 badge, live connection dot, access-key input (stored in `localStorage`, sent as `X-API-Key` on every request through `apiFetch()`; download uses `fetch` → blob → anchor since headers can't ride `<a href>`), strict-mode indicator from `/auth/whoami`, "Demo mode" hint.
- **Cluster strip:** node cards with status, AI-predicted latency, assigned shards, recovering indicator; animated status dots.
- **Analytics row (new):** stat tiles from `/stats` — Stored Files, Logical Data, Physical Shards, **Dedup Savings %**, Unique Chunks, Audit Entries w/ chain status; storage efficiency bar showing logical vs physical.
- **Upload panel:** same drag/drop + XHR progress + API key header; success toast uses real response fields (`chunks`, `dedup_hits`, `dedup_saved_bytes` — fixes undefined `res.replicas`).
- **Files table:** filename/ID, version badge, logical size, engine/chunks badge, dedup badge, replica badge, checksum, uploaded-at, actions (Download, History modal, Delete with confirm — admin).
- **Operations panel:** Create Checkpoint, Trigger Recovery (select from node list; sends hostname), Retrain AI, Clear Security Blocks (calls coordinator `/clear-security-blocks`), Rotate Keys / Rekey (admin), Verify Audit Chain.
- **AI & Security panel:** blocked IPs, quarantined files, drift gauge + threshold (`/ai-status` drift), model registry versions, alerts feed rendered with `esc()` and structured "why" drivers (top_drivers z-scores) — no raw `innerHTML` of server strings.
- **Audit trail panel (new):** last 8 entries (time, role/actor badge, action, resource, hash prefix) + "Verify chain" button showing valid/broken and head hash.
- **Version history modal:** unchanged behavior + safe rendering.
- **Real-time:** `EventSource('/events')` triggers toast on alerts and refreshes panels; fallback polling every 4s for stats/AI/audit and every 15s for node status; SSE errors fall back silently.
- **XSS hardening:** single `esc()` helper used for every interpolated server value; event handlers use `data-*` attributes/delegation instead of inline string interpolation where filenames are involved.

---

### WS6 — Platform, Config, CI, Docs

#### 5.6.1 Environment configuration (all optional, sane defaults)

| Variable | Service | Default | Purpose |
|---|---|---|---|
| `FTS_DATA_DIR` | coord, node | `/data` | Data directory (enables local tests) |
| `PORT` | node | `5100` | Listen port |
| `NODE_URLS`, `REDIS_HOST`, `REDIS_PORT`, `NODE_URL` | existing | as today | unchanged |
| `FTS_REDIS_RETRIES`, `FTS_DISABLE_BACKGROUND` | coord, node, ai | `5`, `0` | Testability / fast startup |
| `ENTERPRISE_MASTER_KEY`, `FTS_KEY_RING`, `FTS_ACTIVE_KID` | coord | see WS2 | Key ring |
| `FTS_API_KEYS`, `FTS_INCLUDE_DEMO_KEYS`, `FTS_STRICT_AUTH` | coord | demo keys, `1`, `0` | API key registry / enforcement |
| `FTS_CLUSTER_SECRET`, `FTS_AUTH_SKEW` | coord, node | empty (off), `300` | Request signing |
| `FTS_CHUNK_MIN/AVG/MAX`, `FTS_DEDUP`, `FTS_K`, `FTS_M` | coord | `16384/65536/262144`, `1`, `2`, `1` | Chunking / erasure |
| `FTS_MAX_UPLOAD_BYTES` | coord | `0` (unlimited) | Upload cap |
| `AI_ANALYZER_URL` | coord | `http://ai-analyzer:5200` | AI proxy target |
| `MAX_RAM_CACHE_ITEMS`, `MAX_RAM_CACHE_BYTES` | node | `100`, `268435456` | RAM tier bounds |
| `FTS_MODEL_DIR`, `FTS_DRIFT_THRESHOLD`, `FTS_AUTO_RETRAIN`, `FTS_THREAT_THRESHOLD`, `FTS_RATE_WINDOW`, `FTS_RATE_THRESHOLD`, `FTS_RATE_MAX_IPS`, `FTS_CLASSIFIER_SNAPSHOT_EVERY` | ai | `/data/models`, `1.0`, `0`, `0.6`, `10`, `15`, `10000`, `25` | AI 2.0 tuning |

#### 5.6.2 Compose & containers

- `docker-compose.yml` and `docker-compose.prod.yml`: add `FTS_CLUSTER_SECRET` (both coordinator and nodes, `${FTS_CLUSTER_SECRET:-fts-dev-cluster-secret}`), `FTS_STRICT_AUTH` (default `0` in dev; prod file sets `${FTS_STRICT_AUTH:-0}` with comment to enable), `FTS_DATA_DIR=/data` explicit, `FTS_AUTO_RETRAIN=1` + `FTS_MODEL_DIR=/data/models` on analyzer, `AI_ANALYZER_URL=http://ai-analyzer:5200` on coordinator, `FTS_API_KEYS` passthrough, Redis appendonly volume (`redis_data:/data`, `redis-server --appendonly yes`) so pub/sub state survives restarts.
- Optional observability profile in prod compose: `prometheus` (scrapes coordinator:5000/metrics, node1-3:5100/metrics, ai:5200/metrics) + `grafana` (provisioned datasource + dashboard JSON) under `profiles: ["observability"]`; files under `observability/prometheus/prometheus.yml`, `observability/grafana/provisioning/...`, `observability/grafana/dashboards/faultvault.json`.
- Add `.dockerignore` to `coordinator/`, `node/`, `ai/` (`__pycache__`, `*.pyc`, `*.db`, `.pytest_cache`, `tests`, `Dockerfile`, etc.).
- Dockerfiles otherwise unchanged (already multi-stage, non-root, healthchecked). `EXPOSE` unchanged.

#### 5.6.3 CI, packaging, docs

- `pyproject.toml`: version `2.0.0`, description updated, classifiers unchanged, add `[tool.pytest.ini_options] testpaths=["tests"]` and `addopts="-q"`.
- `.github/workflows/release.yml`: run `python -m pytest tests/ -q` (includes legacy scripts as tests or keep explicit legacy commands) — keep `python tests/test_enterprise_phase4.py` and `python ai/test_hybrid.py` explicit plus `python -m pytest tests/test_nextgen_unit.py tests/test_e2e_v2.py -q`.
- `scripts/build_release.{sh,bat}`: tag images `v2.0.0`.
- `README.md`: rewrite for v2 (features table, architecture diagram incl. chunk store, API table, security model & strict mode, key rotation runbook, env reference, testing, dashboard screenshots section). `ai/README.md`: update architecture, endpoints, drift/registry/threat engine. This `plan.md` stays as the design record (linked from README "Roadmap/Design").
- `tests/conftest.py` if needed for path setup.

---

## 6. Data Model & Migrations (summary)

```sql
-- Existing files table gains:
ALTER TABLE files ADD COLUMN manifest       TEXT NOT NULL DEFAULT '';
ALTER TABLE files ADD COLUMN storage_engine TEXT NOT NULL DEFAULT 'legacy';

CREATE TABLE IF NOT EXISTS chunks (
    chunk_hash TEXT PRIMARY KEY,
    size       INTEGER NOT NULL,
    k          INTEGER NOT NULL,
    m          INTEGER NOT NULL,
    kid        TEXT NOT NULL,
    nonce      TEXT NOT NULL,
    nodes      TEXT NOT NULL,             -- JSON list[str], len k+m, "" = slot empty
    refcount   INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chunks_kid ON chunks(kid);

CREATE TABLE IF NOT EXISTS audit_log (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    actor      TEXT NOT NULL,
    role       TEXT NOT NULL,
    action     TEXT NOT NULL,
    resource   TEXT NOT NULL DEFAULT '',
    detail     TEXT NOT NULL DEFAULT '',
    ip         TEXT NOT NULL DEFAULT '',
    prev_hash  TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
```

Manifest example (`files.manifest`):
```json
{"v":2,"k":2,"m":1,"chunk_count":3,
 "chunks":[{"h":"9f2c…","s":65536},{"h":"1ab3…","s":65536},{"h":"77de…","s":12345}]}
```
`files.shards_info` for v2:
```json
{"engine":"chunked-v2","k":2,"m":1,"chunks":3,"physical_bytes":313134,
 "dedup_hits":0,"dedup_saved_bytes":0}
```

---

## 7. API Contracts (new/changed fields only)

- `POST /files` → 200 adds: `engine: "chunked-v2"`, `chunks: int`, `dedup_hits: int`, `dedup_saved_bytes: int`, `physical_bytes: int` (existing keys `status, file_id, filename, version, shards, encrypted, checksum` unchanged). Errors: 403 (threat), 413 (too large), 503 (quorum failed).
- `DELETE /files/<file_id>` → 200 `{status: "deleted", file_id, freed_chunks, promoted_version?}`; 404 unknown.
- `GET /files` → `{files: [...], count}` (`dict` rows; `?all=1` includes non-latest).
- `GET /stats` → see 5.1.8.
- `GET /audit?limit=&offset=` → `{entries: [...], count, head_hash, chain_valid}`; `GET /audit/verify` → `{valid, entries, broken_at, head_hash}`.
- `GET /auth/whoami` → `{role, strict, key_present}`.
- `POST /admin/rekey` → `{status, rotated, failed: [...], active_kid}`; `POST /admin/keys/rotate` body `{kid?, secret?}` (auto-generates kid/secret if omitted) → same + `{kid}`; `GET /admin/keys` → `{active_kid, kids: [...]}`.
- `GET /events` → `text/event-stream` (`event: alert\ndata: {...}` / `: heartbeat`).
- `POST /recover/<node_name>` → accepts hostname (`node2`) or URL-encoded full URL; 404 if unknown node.
- Node: `DELETE /store/<shard_id>` → 200 `{status: "deleted"}`; all non-health routes require signature when `FTS_CLUSTER_SECRET` set.
- AI: `POST /analyze` `{content, content_b64?, filename?}` → threat verdict; `GET /models`; `GET /drift`.

---

## 8. File Change Map

| File | Action | Contents |
|---|---|---|
| `coordinator/chunker.py` | **new** | GEAR table, FastCDC `chunk_bytes`, `chunk_hash` |
| `coordinator/storage_engine.py` | **new** | `ClusterStore`: schema helpers, upload chunks/quorum/rollback, read+reconstruct, release/delete, recover chunks, rekey, stats |
| `coordinator/audit.py` | **new** | `AuditLog` hash-chain append/recent/verify |
| `coordinator/security_ec.py` | rewrite/extend | keep v1 functions; vectorized RS path; `KeyRing`; `encrypt_chunk`/`decrypt_chunk`; hashed API key registry + strict mode + Auditor role; HMAC signing helpers (`sign_request_headers`, `verify_signature` logic shared with node) |
| `coordinator/metrics.py` | extend | histograms, new default metrics |
| `coordinator/app.py` | refactor | env config, signed HTTP client, new middleware/RBAC map, audit hooks, new/updated routes, upload/download dual path, recovery v2, SSE, stats, strict mode, clear-blocks proxy, recovery URL resolution, request timers |
| `coordinator/templates/index.html` | rewrite | Dashboard 2.0 |
| `node/security.py` | **new** | HMAC verification, replay cache |
| `node/app.py` | extend | auth middleware, `DELETE /store/<id>`, env DATA_DIR/PORT, filename sanitize, byte-bounded cache, metrics, disable-background hook |
| `ai/threat_engine.py` | **new** | multi-signal `ThreatAnalyzer` + rule set |
| `ai/mlops.py` | **new** | `ModelRegistry`, `DriftDetector`/helpers |
| `ai/models.py` | extend | baseline stats, `FailurePredictor.explain`, bounded `AccessAnomalyDetector` (env tunables), behavior-preserving |
| `ai/analyzer.py` | refactor | non-fatal Redis + reconnect, threat engine wiring, hot-tier call, deque logs, shared `retrain_models`, registry restore/save, drift loop, new endpoints/metrics |
| `tests/test_nextgen_unit.py` | **new** | unit tests (section 9.1) |
| `tests/test_e2e_v2.py` | **new** | real-node subprocess integration tests (section 9.2) |
| `tests/test_enterprise_phase4.py`, `ai/test_hybrid.py` | **unchanged** | must keep passing |
| `docker-compose.yml`, `docker-compose.prod.yml` | extend | env vars, redis persistence, observability profile |
| `observability/**` | **new** | Prometheus config + Grafana provisioning + dashboard JSON |
| `.dockerignore` (×3 dirs) | **new** | build context hygiene |
| `.github/workflows/release.yml` | extend | new tests |
| `pyproject.toml`, `README.md`, `ai/README.md`, `scripts/build_release.*` | update | v2.0.0, docs, tags |
| `plan.md` | this file | design record |

---

## 9. Testing Strategy

### 9.1 Unit suite — `tests/test_nextgen_unit.py` (pytest, no external services)

1. **Chunker:** deterministic; reassembly equals input; chunk sizes within bounds; single chunk for tiny file; shift-resistance (prepend 100 bytes to a 400KB buffer → ≥70% of chunk hashes shared); min/max parameter edge cases (empty input, exactly min_size, max_size).
2. **Vectorized RS:** for `(2,1),(3,1),(3,2),(4,2)`: `shard_payload` bytes identical to `reedsolo.RSCodec(m).encode`-based reference; reconstruct from every single-erasure and allowed double-erasure combination; full-set reconstruction; legacy `reconstruct_payload`/`shard_payload` roundtrip; header format; perf smoke (64KB `(2,1)` decode < 0.25s — loose bound to avoid CI flake); XOR fallback path when `HAS_REEDSOLO=False` (monkeypatched).
3. **Key ring & chunks:** default kid/key equals `MASTER_KEY_32`; env ring parsing (`kid:hex`, `kid:passphrase`, active selection); encrypt/decrypt chunk roundtrip; wrong kid/AAD/hash fails; `add`/`set_active`; `derive_chunk_key` differs per hash/kid.
4. **API keys/RBAC:** default demo keys map to roles (existing tests); `FTS_API_KEYS` parsing with hashed lookup; invalid key rejected; strict mode (`FTS_STRICT_AUTH=1`) rejects missing key, non-strict defaults Admin; permission matrix incl. Auditor/delete; registry never stores plaintext key material (assert raw key not in registry keys).
5. **Request signing:** sign→verify; tampered method/path/body/timestamp/nonce rejected; expired timestamp rejected; replay nonce rejected (node replay cache unit); body hash handles empty body.
6. **Audit chain:** genesis prev hash; sequential append links; verify valid; tamper with `detail` in a row → verify invalid with `broken_at`; delete middle row → invalid; empty log valid.
7. **Threat engine:** clean code → not malicious; explicit baseline marker → malicious 1.0 (compat); SQLi/XSS/rev shell/powershell-enc/ransomware note → malicious with reasons; ELF magic → malicious; PDF-JS → flagged; base64-encoded SQLi → flagged; high-entropy random text alone → not blocked; novel pattern → learned via `security_classifier.learn_incremental` → flagged; filename double-extension signal.
8. **Drift:** window drawn from baseline distribution → not drifted; window shifted to high CPU → `drifted=True` and `features.cpu.z` large.
9. **Explainability:** normal vector vs critical vector; critical → `top_drivers[0].feature == "cpu"` (or high-z feature), explanation present in alert payload builder.
10. **Models:** `FailurePredictor`/`LatencyPredictor` existing behavior unchanged; `AccessAnomalyDetector` threshold semantics preserved (15 allowed, 16 triggers) and memory bounded (insert 2k IPs then verify size ≤ cap/threshold pruning).
11. **MLOps registry:** save/list/load latest; versions increment; checksum verified; corrupted artifact rejected; metadata fields present.
12. **Metrics v2:** existing exposition assertions still hold; histogram lines format (`_bucket`, `_sum`, `_count`, `+Inf`); unknown metric observation creates histogram.
13. **Threat/analyzer helpers without Redis:** importable modules; drift serialization; `deque` cap.

### 9.2 Integration suite — `tests/test_e2e_v2.py` (pytest, real node subprocesses)

Harness: pick 3 free localhost ports; spawn `python node/app.py` subprocesses with `FTS_DATA_DIR=<tmp>/nodeN`, `PORT`, `NODE_URL`, `FTS_CLUSTER_SECRET=test-cluster-secret`, `FTS_DISABLE_BACKGROUND=1`, `REDIS_PORT=1`; poll `/health`. In-process import `coordinator.app` with env `NODE_URLS=...`, `FTS_DATA_DIR=<tmp>/coord`, `FTS_REDIS_RETRIES=0`, `FTS_DISABLE_BACKGROUND=1`, `FTS_CLUSTER_SECRET=test-cluster-secret`, `ENTERPRISE_MASTER_KEY=<test>`, `FTS_MODEL_DIR=<unused>`; use Flask `test_client()`. Deterministic teardown (`proc.kill`).

Scenarios:
1. **Roundtrip + chunking:** upload 300KB random file → 200, `engine == "chunked-v2"`, `chunks > 1`; download → exact bytes; `/stats` shows logical/physical/unique chunks.
2. **Dedup across versions:** upload same bytes again (v2) → `dedup_hits == chunks`, `physical_bytes == 0` new, unique chunk count unchanged, dedup ratio grows; both versions download; `/files/<id>/versions` lists 2.
3. **Shift-resistant dedup:** upload `prefix + original` → partial dedup (`0 < dedup_saved_bytes < size`), download matches.
4. **Quorum + erasure read:** stop node1 → upload new file succeeds (2 shards = k); download succeeds; metrics `erasure_reconstructions_total` increments **after** success.
5. **Self-healing wiped node:** wipe node1 data dir, restart node1, `POST /recover/node1`; poll until node1 shards restored for chunks assigned to it; verify a previously 2-shard chunk now has 3 shards (fill empty slot) and downloads still work; `self_healing_repairs_total` > 0.
6. **Delete + GC:** delete v2 latest → 200; promoted previous version is latest; chunks with refcount 0 removed from node stores (`GET /store/<shard>` → 404 via direct signed request or node returns 404); stats reflect; delete remaining version.
7. **Key rotation:** upload file under `k1`; `POST /admin/keys/rotate` → rotated ≥ 1, active kid new; chunk row kid updated; download still exact; old shard IDs return 404 on nodes; new uploads use new kid.
8. **Audit chain:** `/audit/verify` valid; entries include upload/download/delete/recover/key events; tamper a row via direct sqlite3 on coordinator DB → verify reports invalid with `broken_at`.
9. **Strict auth (in-process toggle):** with `FTS_STRICT_AUTH=1` (monkeypatch env): no key → 401 on `/files`; demo reader key GET download 200, POST upload 403; writer POST 200, DELETE 403; admin DELETE 200; `/audit` with reader → 403, with admin → 200.
10. **Node signing enforcement:** unsigned direct request to node `/store/...` → 401; `/health` still 200; coordinator (signing) operations all work (implicitly covered).
11. **Legacy compatibility:** insert a legacy-format file row + shard blobs (using v1 `encrypt_payload`/`shard_payload` and node `/store` uploads) into coordinator DB → download succeeds through legacy path; `/recover` repairs a missing legacy shard; delete removes legacy shards.

### 9.3 Regression & manual verification

- `python tests/test_enterprise_phase4.py` → all pass (unchanged assertions).
- `python ai/test_hybrid.py` → all pass.
- Manual: `docker compose -f docker-compose.prod.yml up --build`, open dashboard, upload/download, kill a node container (`docker stop`), verify degraded badge/download still works, restart + recover, rotate keys, verify audit, view `/metrics` and optional Prometheus targets.
- `python -m pytest tests/ -q` green in CI (Linux) and locally (Windows) — note Windows: no `:` in shard IDs; subprocess ports; paths via `os.path`/`pathlib`.

---

## 10. Implementation Order (Milestones)

| Milestone | Scope | Exit criteria |
|---|---|---|
| **M0 — Foundations** | Env config refactor (`FTS_DATA_DIR`, `PORT`, retry/background hooks), `.dockerignore`s, pytest config | Existing tests pass; services importable with temp data dirs |
| **M1 — Crypto & RS core** | `security_ec.py`: GF(256) vectorized RS, `KeyRing`, chunk encrypt/decrypt, hashed key registry + strict mode + Auditor, signing helpers; `audit.py`; `node/security.py` | Unit tests 2–6 green; legacy RS tests still byte-identical |
| **M2 — Storage engine v2** | `chunker.py`, `storage_engine.py` (schema, upload/quorum/rollback, read, release, stats, rekey, chunk recovery) | Unit tests 1, 3, 7 (chunker) green; ClusterStore exercised by e2e harness |
| **M3 — Coordinator & Node wiring** | `app.py` routes/middleware/audit/SSE/metrics; `node/app.py` auth, DELETE, cache bounds, sanitize; `metrics.py` histograms | E2E scenarios 1–11 green; legacy suites green |
| **M4 — AI 2.0** | `threat_engine.py`, `mlops.py`, `models.py` additions, `analyzer.py` refactor + endpoints/metrics | Unit tests 7–13 green; `ai/test_hybrid.py` green |
| **M5 — Dashboard 2.0** | Rewrite `index.html`; SSE toasts; API key handling; analytics/audit/AI panels | Manual browser walkthrough; no XSS sinks; works against local compose |
| **M6 — Platform & release** | Compose updates, observability stack, CI workflow, docs (README, ai/README), version 2.0.0, release scripts | CI green; `docker compose config` valid; docs complete |

Dependencies: M1 → M2 → M3; M4 depends only on M1 (signing not needed) and can run parallel to M2/M3; M5 depends on M3/M4 endpoints; M6 last.

---

## 11. Risks & Mitigations

| Risk | Likelihood | Mitigation |
|---|---|---|
| Vectorized RS diverges from v1 shard format | Low (prototype verified linearity) | Byte-equality tests vs `reedsolo` for multiple `(k,m)`; keep pure-Python fallback; legacy decode fallback on integrity failure |
| Torn reads during online rekey | Medium | Kid-scoped shard IDs; atomic metadata swap after upload; reader retry by re-reading chunk row; rekey serialized by lock; old shards deleted only after commit |
| Dedup refcount races (concurrent uploads of same chunk) | Medium | `INSERT OR IGNORE` + rowcount election inside the DB lock; creator uploads, others increment refcount and reference; creator rollback decrements/deletes own row |
| Upload rollback leaves orphan shards | Low | Best-effort signed DELETE of new shards on failure; `/admin/gc` sweep; orphans don't break correctness |
| Multipart body hashing for request signing | Medium | Prepare request first (`session.prepare_request`), hash `prepared.body`, sign, then `session.send(prepared)`; verified in e2e (signed uploads to nodes pass) |
| Memory pressure on large uploads/downloads | Medium | `FTS_MAX_UPLOAD_BYTES` cap; per-chunk processing on download; node cache byte bound; streaming deferred (documented) |
| E2E subprocess flakiness (ports, startup races, Windows) | Medium | Free-port allocation, `/health` polling with timeout, deterministic kill in `finally`, no fixed sleeps; path-safe shard IDs |
| Redis absent in tests/CI | High (by design) | `FTS_REDIS_RETRIES=0`; coordinator already tolerates `r_client=None` (audit/hot-tier/AI publish skipped); analyzer non-fatal Redis refactor |
| Existing demo behavior breaks (dashboard, keys) | Medium | Demo keys retained; non-strict default; v1 routes/response keys preserved; legacy rows dual path; legacy test scripts unchanged in CI |
| Replay cache memory on node | Low | Bounded dict (4096), TTL pruning, 300s skew window |
| Audit chain truncation from the head/tail not detectable by `verify()` alone | Medium | Expose `entries` + `head_hash` in `/audit/verify` and metric `audit_entries_total`; document anchoring head hash externally (Grafana/Prometheus history) as follow-up |
| Scope creep | High | Non-goals list (3.2); milestones with explicit exit criteria |

---

## 12. Definition of Done

- [ ] `python -m pytest tests/ -q` passes locally (Windows) and in GitHub Actions (Linux), including the two legacy scripts.
- [ ] v1 data rows (legacy engine) still download, heal, and delete; legacy tests pass unmodified.
- [ ] Upload with one node down succeeds with `k` shards and downloads; with two nodes down fails cleanly (503) with no orphaned metadata; upload metrics/counters accurate.
- [ ] Dedup demonstrated across versions and shift-modified files via `/stats` and tests.
- [ ] 64KB missing-shard decode under vectorized RS is ≥25× faster than baseline (measured & noted in README).
- [ ] Strict auth + signed node requests + hash-chained audit verified by tests and exercised in compose (`FTS_CLUSTER_SECRET` set).
- [ ] Key rotation (`/admin/keys/rotate`) re-encrypts chunks online; downloads unaffected; old shards removed.
- [ ] AI: threat engine blocks rule/magic/obfuscated/learned threats while passing clean docs; drift + explainability + registry persisted across restart (Docker volume); analyzer starts without Redis.
- [ ] Dashboard 2.0 shows analytics, dedup, audit chain, AI drift/models, SSE alerts, works with API keys, has no `innerHTML` of server data.
- [ ] `docker compose config` valid for both compose files; optional observability profile provisions Prometheus + Grafana.
- [ ] README/ai/README updated; version bumped to `2.0.0` in `pyproject.toml`, scripts, and image tags.

---

## 13. Future Work (post-v2.0)

1. Streaming multipart uploads/downloads (constant-memory FastCDC over request stream; HTTP Range reads).
2. Coordinator HA: shared metadata store or Raft; leader-elected health monitor; distributed recovery locks.
3. mTLS between coordinator and nodes (replace shared-secret HMAC) + per-tenant keys/quotas.
4. S3-compatible gateway and `fts` CLI/SDK package.
5. Compression before encryption (per-chunk, opt-in) and placement policies (rack/zone aware, capacity-weighted).
6. External audit anchoring (ship `head_hash` to append-only sink) and a real WORM audit store.
7. Automated rekey scheduler and background scrubbing (bit-rot detection with periodic shard checksum verification).
