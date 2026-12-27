# 🧠 AI-Analyzer 2.0 — Threat Intelligence & MLOps

The **AI-Analyzer** service provides machine-learning-driven analytics, predictive failure detection, active threat mitigation, online incremental learning, drift detection, and a versioned model registry for FaultTolerant Storage v2.

It subscribes to Redis (`telemetry_channel`, `security_events`) and degrades gracefully when Redis is unavailable — the Flask API stays up either way.

---

## 🛠️ Technology Stack
- **Engine:** Python 3.x
- **ML:** `scikit-learn` (Isolation Forest, Linear Regression, HashingVectorizer, MultinomialNB), `numpy`, `joblib`
- **Messaging/state:** `Redis` (Pub/Sub + hot state; optional at startup)
- **API:** `Flask` (diagnostics, `/analyze`, `/models`, `/drift`, `/retrain`, `/feedback`, Prometheus `/metrics` on port `5200`)

---

## 🏗️ Architecture

```text
[ Storage Nodes ] ─ telemetry every 5s ─▶ Redis Pub/Sub ─────────────┐
[ Coordinator ] ─ security events ─────▶ (telemetry_channel,          │
                                          security_events)            │
                                                                       ▼
                                                              [ AI-Analyzer ]
                                                                       │
        ┌──────────────────┬──────────────────┬────────────────────┐
        │ Threat Engine    │ Models (v registry)│ Drift Detector     │
        │ (multi-signal,   │ (joblib + SHA-256) │ (baseline vs live  │
        │ explainable)     │ persists/restores  │ telemetry z-scores)│
        └──────────────────┴──────────────────┴────────────────────┘
                                                                       │
        ┌──────────────────┬──────────────────┬────────────────────┐
        │ Coordinator ◀────│ /retrain, /analyze│ ◀──── alerts,     │
        │ /stats, /audit   │ /models, /drift   │ health_anomaly,   │
        │ /auth/whoami     │ /metrics          │ malicious_upload  │
        └──────────────────┴──────────────────┴────────────────────┘
```

---

## 🤖 Models (`ai/models.py`)

| Model | Algorithm | Purpose |
|---|---|---|
| `FailurePredictor` | Ensembled Isolation Forests (global + local) | Predictive node-failure anomaly detection; `.explain()` returns top drivers + z-scores |
| `LatencyPredictor` | Ensembled Linear Regressions (global + local) | Intelligent load-balancing latency estimation |
| `ContentClassifier` | `HashingVectorizer` + `MultinomialNB.partial_fit()` | Online incremental content-security classifier (Pattern 2) |
| `AccessAnomalyDetector` | Bounded rolling-window volumetric threshold | DDoS/abuse IP detection (IP + byte bounded) |

Models are **persisted through the versioned `ModelRegistry`** (`ai/mlops.py`) so they survive restarts, instead of being re-trained from synthetic data on every boot.

---

## 🛡️ Threat Engine (`ai/threat_engine.py`)

A multi-signal, explainable analyzer combines into a noisy-OR risk score (`FTS_THREAT_THRESHOLD`, default `0.6`):

| Signal | What it catches |
|---|---|
| Rule set | SQLi, XSS, command injection, reverse shell, PowerShell encoded commands, ransomware notes, PHP webshells, explicit baseline markers |
| Base64 de-obfuscation | Obfuscated payloads decoded then re-scanned |
| Magic bytes | ELF, PE (MZ), Mach-O, PDF with JavaScript/Launch |
| Shannon entropy | Packed/encrypted content (> 7.6 bits/byte) |
| ML classifier | Online incremental NB (learns from `/feedback`) |
| Double extension | `document.pdf.exe` style masquerading |

Each signal contributes a human-readable reason, so blocked uploads are actionable.

```http
POST /analyze
{ "content": "...", "content_b64": "...", "filename": "x.sql" }
→ { "malicious": true, "risk_score": 0.9, "reasons": [...], "signals": {...} }
```

---

## 📦 Model Registry (`ai/mlops.py`)

Versioned, checksummed artifacts:

```
<FTS_MODEL_DIR>/<name>/v0001.joblib   (+ v0001.meta.json)
```

- `registry.save(name, payload, metadata)` — persists + SHA-256
- `registry.load_latest(name)` — verifies checksum before returning; rejects corrupted artifacts
- Registry summary is published to Redis (`model_registry`) on startup and after retrain.

---

## 📈 Drift Detection

`DriftDetector` compares a live telemetry window (last 60 records) against baseline statistics captured at training time:

```
drift_index = max_features |window_mean − baseline_mean| / (baseline_std + ε)
drifted     = drift_index > FTS_DRIFT_THRESHOLD (default 1.0)
```

Evaluated every 12 telemetry messages; stored to Redis (`model_drift`) and exposed via `/drift` and Prometheus (`fts_ai_drift_index`, `fts_ai_drifted`). With `FTS_AUTO_RETRAIN=1`, a drift past cooldown triggers an automatic retrain.

---

## 🔌 Endpoints (port 5200)

| Endpoint | Method | Description |
|---|---|---|
| `GET /health` | GET | Service + Redis connectivity |
| `GET /status` | GET | Health states, blocks, alerts, drift, models |
| `GET /analyze` | POST | Ad-hoc multi-signal threat analysis |
| `GET /models` | GET | Versioned model registry listing |
| `GET /drift` | GET | Last drift-detection result |
| `POST /retrain` | POST | Retrain local models on live telemetry + baseline; snapshot to registry |
| `POST /feedback` | POST | Incremental content-classifier learning (`label` 0/1) |
| `POST /clear-blocks` | POST | Clear `blocked_ips` / `blocked_files` |
| `GET /metrics` | GET | Prometheus exposition (`fts_ai_*`, drift gauges, model versions) |

---

## ⚙️ Configuration

| Variable | Default | Purpose |
|---|---|---|
| `REDIS_HOST` / `REDIS_PORT` | `redis` / `6379` | Redis (optional; service starts without it) |
| `FTS_MODEL_DIR` | `/data/models` | Model registry persistence directory |
| `FTS_DRIFT_THRESHOLD` | `1.0` | Drift z-score cutoff |
| `FTS_AUTO_RETRAIN` | `0` | Auto-retrain on drift (`1` = on) |
| `FTS_AUTO_RETRAIN_COOLDOWN` | `300` | Seconds between auto-retrains |
| `FTS_CLASSIFIER_SNAPSHOT_EVERY` | `25` | Save classifier to registry every N feedback updates |
| `FTS_THREAT_THRESHOLD` | `0.6` | Malicious risk-score cutoff |
| `FTS_RATE_WINDOW` / `FTS_RATE_THRESHOLD` / `FTS_RATE_MAX_IPS` | `10s` / `15` / `10000` | Volumetric detector tuning |

---

## 🧪 Tests

```bash
# AI hybrid suite (v1 behavior preserved)
python ai/test_hybrid.py

# Full unit suite (coordinator + AI v2)
python -m pytest tests/ -q
```
