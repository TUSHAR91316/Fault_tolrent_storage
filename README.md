# 💾 FaultTolerant Storage v2.0 — "Autonomous Zero-Trust Data Mesh"

> **Course:** 21CSE479T — Fault Tolerant Systems &nbsp;|&nbsp; **Maintainer:** Tushar &nbsp;|&nbsp; **Version:** 2.0.0

[![Python Package](https://img.shields.io/badge/Python-Package%20v2.0.0-blue.svg)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-Microframework-black.svg)](https://flask.palletsprojects.com/)
[![Docker Multi-Stage](https://img.shields.io/badge/Docker-Multi--Stage-2496ED.svg)](https://docker.com)
[![Redis](https://img.shields.io/badge/Redis-Cache--Broker-DC382D.svg)](https://redis.io)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-ML--Framework-F7931E.svg)](https://scikit-learn.org)
[![AES-256-GCM](https://img.shields.io/badge/Encryption-AES--256--GCM-green.svg)]()
[![Prometheus](https://img.shields.io/badge/Prometheus-Observability-E6522C.svg)](https://prometheus.io)

---

## 📖 Overview

**FaultTolerant Storage** is an enterprise-grade distributed storage engine rebuilt for v2 as a **content-addressed, deduplicated, chunked data mesh**.

| v1 (Phase 4) | v2.0 (this release) |
|---|---|
| Monolithic whole-file blobs | Content-defined chunks (FastCDC) with global dedup across files & versions |
| Single-blob AES-GCM envelope | Per-chunk AES-256-GCM bound to (key-id, content hash) via HKDF |
| Reed-Solomon K=2/M=1, byte-loop decode (~0.50 s/64 KB) | Vectorized GF(256) Reed-Solomon (~50–150× faster), generic K+M |
| Write success with ≥1 shard (silent data loss) | Quorum writes (≥ K shards) with alternate-node failover & rollback |
| Demo-grade security (plaintext keys, anonymous→Admin) | Zero-trust: hashed API keys, strict mode, Auditor role, HMAC-signed node traffic, online key rotation |
| No delete / GC / audit | Reference-counted delete + GC, tamper-evident hash-chained audit log |
| AI: ephemeral synthetic models, toy threat scan | AI 2.0: versioned model registry, multi-signal threat engine, drift detection + explainable anomalies |
| Hand-rolled counters | Histogram-capable metrics + SSE events + `/stats` / `/audit` / `/auth/whoami` |

The system remains **fully backward compatible**: v1 legacy files (single-blob rows) keep working, and the v1 test suites (`tests/test_enterprise_phase4.py`, `ai/test_hybrid.py`) still pass unmodified.

---

## ✨ v2.0 Capabilities

### Storage Engine 2.0
- **Content-defined chunking** (FastCDC-lite, deterministic GEAR table): shift-resistant, reproducible chunk boundaries → dedup works across files, versions, and even shift-modified content.
- **Global content-addressed dedup**: chunks keyed by SHA-256(plaintext); stored once, reference-counted, garbage-collected on delete.
- **Per-chunk AEAD encryption**: AES-256-GCM under a HKDF-SHA256 key bound to `(key-id, content-hash)`; nonce + AAD prevent tampering.
- **Vectorized Reed-Solomon (K+M)**: GF(256) numpy implementation byte-identical to `reedsolo` shards; fast erasure solve with `reedsolo` error-correction fallback.
- **Quorum writes**: a chunk is committed only when ≥ K shards land; alternate-node placement + rollback on failure (fixes v1's silent data-loss bug).
- **Chunk-level self-healing**: on node recovery, verifies assigned shards exist and refills under-replicated chunks.
- **Online key rotation / rekey**: shard IDs embed the key id, so rotation never overwrites live data; old shards are GC'd after commit.
- **Delete + GC**: reference-counted chunks; `DELETE /files/<id>` frees zero-ref chunks and promotes the next version.

### Zero-Trust 2.0
- **Hashed API-key registry** (plaintext never stored); `Admin`, `Writer`, `Reader`, `Auditor` roles.
- **Strict-auth mode** (`FTS_STRICT_AUTH=1`): missing key → 401 (off by default for v1 UI compatibility).
- **HMAC-SHA256 signed coordinator↔node requests** with timestamp skew + nonce replay protection (`FTS_CLUSTER_SECRET`).
- **Tamper-evident audit log**: hash-chained SQLite log (`entry_hash = SHA-256(prev_hash ‖ …)`); `/audit` + `/audit/verify`.

### AI 2.0 (MLOps-grade)
- **Multi-signal threat engine**: regex rules (SQLi, XSS, command injection, reverse shell, ransomware notes, webshells), base64 de-obfuscation, ELF/PE/Mach-O/PDF magic bytes, Shannon entropy, plus the online incremental NB classifier — all combined into an explainable noisy-OR risk score.
- **Versioned model registry** (`joblib` + SHA-256 checksums): models persist across restarts (`FTS_MODEL_DIR`).
- **Drift detection**: live telemetry window vs. baseline statistics; `drift_index` + per-feature z-scores; optional auto-retrain (`FTS_AUTO_RETRAIN=1`).
- **Explainable anomalies**: `FailurePredictor.explain()` returns top drivers with z-scores, surfaced in health alerts.
- **Bounded volumetric detector** + fixed hot-tier promotion (RAM cache bounded by items **and** bytes).

### Observability & API
- Histogram-capable Prometheus metrics (`http_request_duration_seconds`, dedup, quorum, self-healing, key rotation, audit, drift).
- `/stats` (dedup ratio, logical vs physical bytes), `/audit`, `/audit/verify`, `/auth/whoami`, `/events` (SSE).
- New admin endpoints: `/admin/keys`, `/admin/keys/rotate`, `/admin/rekey`, `/admin/gc`, `/clear-security-blocks`.

---

## 🏗️ Architecture

```text
                           ┌──────────────────────────────────────────┐
         Client / UI ─────▶│  Coordinator (5000)                      │
         (X-API-Key)        │  ├─ RBAC + strict auth + audit hash chain│
                           │  ├─ Storage Engine v2: chunked dedup     │
                           │  │    per-chunk AES-GCM, vectorized RS   │
                           │  │    quorum writes, self-healing, rekey │
                           │  ├─ HMAC-signed client to nodes          │
                           │  └─ /stats, /audit, /events, /auth/whoami│
                           └───────────┬──────────────┬───────────────┘
                                       │ signed shard ops │
              ┌────────────────────────┘  └──────────────────────────┐
              ▼                                                      ▼
        ┌─────────────┐                                        ┌─────────────┐
        │ Node 1      │                                        │ Node 2 … N  │
        │ (5100)      │   HMAC verify + replay cache           │  (5100)     │
        │ shard disk  │                                        │             │
        │ + RAM tier  │                                        │             │
        └──────┬──────┘                                        └──────┬──────┘
               │ telemetry every 5s                                  │
               └──────────────────────┬──────────────────────────────┘
                                      ▼
                              ┌───────────────┐
                              │   Redis 7     │  pub/sub + hot state
                              └───────┬───────┘
                                      ▼
                              ┌───────────────┐
                              │ AI Analyzer   │  threat engine, models,
                              │   (5200)      │  drift, registry
                              └───────────────┘
```

---

## 🚀 Quick Start

### Option A — Docker Compose (recommended)

```bash
# Dev (single command)
docker compose up --build

# Prod (hardened, healthchecks, log rotation, Redis persistence)
docker compose -f docker-compose.prof.yml up --build -d

# With optional observability (Prometheus + Grafana)
docker compose -f docker-compose.prod.yml --profile observability up --build
```

Services:
- Coordinator UI: `http://localhost:5000`
- Coordinator metrics: `http://localhost:5000/metrics`
- Node metrics: `http://localhost:5101/metrics` … `5103`
- AI Analyzer: `http://localhost:5200` (`/health`, `/status`, `/drift`, `/models`, `/analyze`)

Enable strict auth / real cluster secret in prod:
```bash
export FTS_CLUSTER_SECRET="<strong-random-secret>"
export FTS_STRICT_AUTH=1
docker compose -f docker-compose.prod.yml up -d
```

### Option B — Python package

```bash
pip install -e .
fts-coordinator   # port 5000
fts-node          # port 5100 (run 3× with different PORT/NODE_URL)
fts-analyzer      # port 5200
```

All services honor `FTS_DATA_DIR` (default `/data`) so you can run locally without Docker.

---

## 🔐 Security Model

| Layer | Mechanism |
|---|---|
| Client→Coordinator | API key (`X-API-Key`); RBAC; strict mode optional |
| Coordinator→Node | HMAC-SHA256 signed requests (`FTS_CLUSTER_SECRET`), timestamp skew + nonce replay cache |
| Data at rest | Per-chunk AES-256-GCM; key derived via HKDF(key-id, content hash) |
| Key management | Env key ring `FTS_KEY_RING` (`kid:secret;…`); online rotation at `/admin/keys/rotate` |
| Audit | Hash-chained append-only log; `/audit/verify` detects insertion/deletion/modification |

> **Dedup trade-off:** content-addressed dedup necessarily reveals *whether* a chunk exists (standard for deduplicating stores). Confidentiality of chunk *contents* is preserved because each unique chunk has a single per-chunk encrypted copy.

---

## 🧪 Testing

```bash
# Legacy v1 suites (must still pass)
python tests/test_enterprise_phase4.py
python ai/test_hybrid.py

# v2 next-gen unit suite
python -m pytest tests/ -q
```

CI (`.github/workflows/release.yml`) runs all three on every push/PR and on tags (`v*`).

---

## 🔧 Configuration

| Variable | Services | Default | Purpose |
|---|---|---|---|
| `FTS_DATA_DIR` | coord, node | `/data` | Data directory |
| `PORT` | node | `5100` | Listen port |
| `NODE_URLS` / `NODE_URL` | coord, node | see compose | Node endpoints |
| `REDIS_HOST`/`PORT` | all | `localhost`/`6379` | Redis (optional; graceful degrade) |
| `FTS_CLUSTER_SECRET` | coord, node | *(off)* | HMAC signing between services |
| `FTS_STRICT_AUTH` | coord | `0` | `1` = require API key on every write |
| `FTS_KEY_RING` / `FTS_ACTIVE_KID` | coord | `k1 = SHA-256(master)` | Key ring for chunk encryption |
| `FTS_API_KEYS` | coord | demo keys | `Role:key;…` (hashed) |
| `FTS_K` / `FTS_M` | coord | `2` / `1` | Reed-Solomon data + parity shards |
| `FTS_DEDUP` | coord | `1` | `0` = legacy single-blob path |
| `FTS_CHUNK_MIN/AVG/MAX` | coord | `16384` / `65536` / `262144` | FastCDC chunk sizing |
| `FTS_MAX_UPLOAD_BYTES` | coord | `0` (unlimited) | Upload size cap |
| `AI_ANALYZER_URL` | coord | `http://ai-analyzer:5200` | AI proxy target |
| `MAX_RAM_CACHE_ITEMS`/`BYTES` | node | `100` / `256 MiB` | RAM hot-tier bounds |
| `FTS_MODEL_DIR` | ai | `/data/models` | Model registry persistence |
| `FTS_DRIFT_THRESHOLD` | ai | `1.0` | Drift z-score threshold |
| `FTS_AUTO_RETRAIN` | ai | `0` | Auto-retrain on drift |
| `FTS_THREAT_THRESHOLD` | ai | `0.6` | Malicious risk-score cutoff |

---

## 📂 Project Structure

```
fault_tolerant_storage/
├── coordinator/
│   ├── app.py              # v2 coordinator API + storage engine wiring
│   ├── storage_engine.py   # chunked dedup, quorum, read/repair/delete/rekey/stats
│   ├── security_ec.py      # key ring, vectorized RS, chunk AEAD, hashed keys, signing
│   ├── audit.py            # tamper-evident hash-chained audit log
│   ├── metrics.py          # histogram-capable Prometheus exporter
│   ├── chunker.py          # FastCDC content-defined chunking
│   ├── Dockerfile          # multi-stage, non-root, healthchecked
│   └── templates/index.html # Dashboard 2.0 (XSS-safe, SSE, analytics, audit)
├── node/
│   ├── app.py              # shard store + RAM tier + signing middleware + DELETE
│   ├── security.py         # HMAC verification + replay cache
│   ├── Dockerfile
│   └── requirements.txt
├── ai/
│   ├── analyzer.py         # subscriber, threat engine, registry, drift, endpoints
│   ├── models.py           # FailurePredictor.explain, bounded detector, baseline stats
│   ├── threat_engine.py    # multi-signal explainable threat detection
│   ├── mlops.py            # versioned model registry + drift detector
│   ├── Dockerfile
│   └── requirements.txt
├── tests/
│   ├── test_enterprise_phase4.py   # v1 legacy (unchanged, still passes)
│   ├── test_hybrid.py              # v1 AI (unchanged, still passes)
│   └── test_nextgen_unit.py        # v2 unit suite (23 tests)
├── docker-compose.yml / docker-compose.prod.yml
├── pyproject.toml            # v2.0.0
├── scripts/build_release.{sh,bat}
└── plan.md                   # full v2.0 design record
```

---

## 📋 Roadmap / What Changed from v1

See `plan.md` for the full implementation contract (milestones M0–M6, risk register, definition of done). Highlights fixed vs. v1:

- **B1** upload no longer succeeds without quorum; **B2** recovery resolves nodes by hostname and verifies shard presence; **B3** vectorized RS decode (~0.001 s vs 0.50 s per 64 KB); **B4** chunking + dedup + size cap; **B5** delete + GC; **B6** hashed keys + strict mode + Auditor; **B7** signed node traffic + filename sanitization; **B8** audit log; **B9** hot-tier promotion wired; **B10** bounded rate detector; **B11–B12** model registry + multi-signal threat engine; **B13** non-fatal Redis; **B14** histograms; **B15** dashboard rewrite (no XSS, no `localhost:5200` browser call, real response fields).

### Future work (post-v2.0)
Streaming multipart uploads, coordinator HA (Raft), mTLS between services, S3-compatible gateway + `fts` CLI, per-tenant keys/quotas, compression before encryption, external audit anchoring.
