"""
AI Analyzer 2.0 — FaultTolerant Storage v2.

Subscribes to Redis (telemetry_channel, security_events), runs the multi-signal
threat engine, predictive failure / latency models, volumetric access detection,
drift detection and optional auto-retrain. Model artifacts are persisted through
the versioned ModelRegistry so they survive restarts.

Designed to degrade gracefully: Redis is optional at startup and the subscriber
reconnects on drop; the Flask API stays up either way.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from typing import Optional

import numpy as np
import redis
from flask import Flask, jsonify, request, Response

try:
    from ai.models import (
        failure_predictor, latency_predictor, security_classifier,
        access_anomaly_detector,
    )
    from ai.threat_engine import analyze as threat_analyze
    from ai.mlops import ModelRegistry, DriftDetector
except ImportError:  # container standalone
    from models import (  # type: ignore
        failure_predictor, latency_predictor, security_classifier,
        access_anomaly_detector,
    )
    from threat_engine import analyze as threat_analyze  # type: ignore
    from mlops import ModelRegistry, DriftDetector  # type: ignore


# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────
def _env_bool(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)  # type: ignore[name-defined]
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except Exception:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except Exception:
        return default


REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
MODEL_DIR  = os.environ.get("FTS_MODEL_DIR", "/data/models")
DRIFT_THRESHOLD = _env_float("FTS_DRIFT_THRESHOLD", 1.0)
AUTO_RETRAIN    = _env_bool("FTS_AUTO_RETRAIN", False)
AUTO_RETRAIN_COOLDOWN = _env_int("FTS_AUTO_RETRAIN_COOLDOWN", 300)
CLASSIFIER_SNAPSHOT_EVERY = _env_int("FTS_CLASSIFIER_SNAPSHOT_EVERY", 25)
HOT_TIER_THRESHOLD = 3

# ─────────────────────────────────────────────────────────────────────────────
# Flask app
# ─────────────────────────────────────────────────────────────────────────────
app = Flask(__name__)

metrics_log = deque(maxlen=500)
alerts_log  = deque(maxlen=50)
log_lock    = threading.Lock()

# ─────────────────────────────────────────────────────────────────────────────
# Redis — optional at startup; subscriber reconnects on drop
# ─────────────────────────────────────────────────────────────────────────────
_redis_lock = threading.Lock()


def connect_redis_fast(timeout: float = 2.0):
    """Single fast connection attempt; returns None if Redis is down."""
    try:
        client = redis.Redis(host=REDIS_HOST, port=REDIS_PORT,
                             decode_responses=True,
                             socket_connect_timeout=timeout,
                             socket_timeout=timeout)
        client.ping()
        print(f"[AI] Connected to Redis at {REDIS_HOST}:{REDIS_PORT}")
        return client
    except Exception as e:
        print(f"[AI] Redis not available: {e}")
        return None


redis_client = connect_redis_fast()


def get_redis():
    with _redis_lock:
        return redis_client


def set_redis(client):
    global redis_client
    with _redis_lock:
        redis_client = client


# ─────────────────────────────────────────────────────────────────────────────
# Model registry + drift
# ─────────────────────────────────────────────────────────────────────────────
registry = ModelRegistry(MODEL_DIR)
drift_detector = DriftDetector(failure_predictor.baseline_stats, threshold=DRIFT_THRESHOLD)
_last_retrain = 0.0
_retrain_lock = threading.Lock()
_classifier_updates = 0


def _publish(payload: dict, channel: str = "alerts_channel") -> None:
    r = get_redis()
    if not r:
        return
    try:
        pipe = r.pipeline()
        pipe.lpush("system_alerts", json.dumps(payload))
        pipe.ltrim("system_alerts", 0, 99)
        pipe.publish(channel, json.dumps(payload))
        pipe.execute()
    except Exception:
        set_redis(None)


def publish_alert(alert: dict) -> None:
    alert["timestamp"] = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
    with log_lock:
        alerts_log.append(alert)
        if len(alerts_log) > 50:
            alerts_log.popleft()
    _publish(alert)
    print(f"[AI] ALERT [{alert.get('type','?')}]: {alert.get('message','')}")


def _restore_models() -> None:
    """Load latest persisted model artifacts into the in-memory models."""
    global failure_predictor, latency_predictor, security_classifier
    payload, meta = registry.load_latest("failure_local")
    if payload is not None:
        failure_predictor.local_model = payload
        print(f"[AI] Restored failure_local model {meta.version}")
    payload, meta = registry.load_latest("latency_local")
    if payload is not None:
        latency_predictor.local_model = payload
        print(f"[AI] Restored latency_local model {meta.version}")
    payload, meta = registry.load_latest("content_classifier")
    if payload is not None:
        security_classifier.classifier = payload
        print(f"[AI] Restored content_classifier {meta.version}")


def _snapshot_models() -> None:
    """Persist current in-memory models to the registry (best effort)."""
    meta = registry.save("failure_local", failure_predictor.local_model,
                         {"notes": "live retrain snapshot"})
    if meta:
        publish_alert({"type": "model_snapshot", "message": f"failure_local persisted {meta.version}"})
    meta = registry.save("latency_local", latency_predictor.local_model, {"notes": "live retrain snapshot"})
    if meta:
        publish_alert({"type": "model_snapshot", "message": f"latency_local persisted {meta.version}"})
    meta = registry.save("content_classifier", security_classifier.classifier,
                         {"notes": "live retrain snapshot"})
    if meta:
        publish_alert({"type": "model_snapshot", "message": f"content_classifier persisted {meta.version}"})


def retrain_models() -> dict:
    """Shared retrain: fit local models on live telemetry + baseline, snapshot to registry."""
    global _last_retrain
    with log_lock:
        records = list(metrics_log)

    if not records:
        return {"error": "No telemetry records collected yet."}, 400

    cpu_vals     = [r["cpu"] for r in records]
    ram_vals     = [r["ram"] for r in records]
    disk_vals    = [r["disk"] for r in records]
    latency_vals = [r["latency"] for r in records]

    np.random.seed(42)
    n_baseline = 100
    base_cpu     = np.random.uniform(5.0, 60.0, n_baseline)
    base_ram     = np.random.uniform(20.0, 70.0, n_baseline)
    base_disk    = np.random.uniform(10.0, 80.0, n_baseline)
    base_latency = np.random.uniform(0.01, 0.2, n_baseline)

    all_cpu     = cpu_vals + list(base_cpu)
    all_ram     = ram_vals + list(base_ram)
    all_disk    = disk_vals + list(base_disk)
    all_latency = latency_vals + list(base_latency)

    X_failure = np.column_stack((all_cpu, all_ram, all_disk, all_latency))
    failure_predictor.local_model.fit(X_failure)
    failure_predictor.baseline_stats = {
        "cpu": {"mean": float(np.mean(all_cpu)), "std": float(np.std(all_cpu))},
        "ram": {"mean": float(np.mean(all_ram)), "std": float(np.std(all_ram))},
        "disk": {"mean": float(np.mean(all_disk)), "std": float(np.std(all_disk))},
        "latency": {"mean": float(np.mean(all_latency)), "std": float(np.std(all_latency))},
    }
    drift_detector.baseline = failure_predictor.baseline_stats

    file_sizes = np.random.uniform(0.1, 10.0, len(all_cpu))
    X_latency = np.column_stack((all_cpu, all_ram, file_sizes))
    y_latency = 0.05 + np.array(all_cpu)*0.001 + np.array(all_ram)*0.0005 + file_sizes*0.003
    y_latency = np.clip(y_latency, 0.01, 2.0)
    latency_predictor.local_model.fit(X_latency, y_latency)

    metrics = {
        "failure_samples": len(all_cpu),
        "latency_mae": float(np.mean(np.abs(
            latency_predictor.local_model.predict(X_latency) - y_latency))),
    }
    _snapshot_models()
    with _retrain_lock:
        _last_retrain = time.time()

    # push registry summary + drift to redis
    r = get_redis()
    if r:
        try:
            reg_summary = {
                m.name: {"latest": m.version, "created_at": m.created_at}
                for name in ("failure_local", "latency_local", "content_classifier")
                for m in [registry.list(name)[-1]] if registry.list(name)
            }
            r.set("model_registry", json.dumps(reg_summary))
            r.set("model_drift", json.dumps(drift_detector.last or {
                "drift_index": 0.0, "drifted": False, "threshold": DRIFT_THRESHOLD}))
        except Exception:
            set_redis(None)

    publish_alert({
        "type": "model_retrained",
        "message": f"Autonomic Optimization: local models retrained on {len(records)} live "
                   f"telemetry records + {n_baseline} baseline samples.",
    })
    return {
        "status": "retrained",
        "records_used": len(records),
        "message": f"Local models retrained on {len(records)} live metrics + {n_baseline} baseline samples.",
        "versions": {name: (registry.list(name)[-1].version if registry.list(name) else None)
                     for name in ("failure_local", "latency_local", "content_classifier")},
        "metrics": metrics,
    }, 200


# ─────────────────────────────────────────────────────────────────────────────
# Download-count tracker for intelligent hot-tiering promotion
# ─────────────────────────────────────────────────────────────────────────────
def _track_and_promote_hot_file(file_id: str) -> None:
    """Increment download count; promote to hot_files set at threshold."""
    r = get_redis()
    if not r:
        return
    try:
        counter_key = f"dl_count:{file_id}"
        count = r.incr(counter_key)
        r.expire(counter_key, 3600)
        if count >= HOT_TIER_THRESHOLD:
            r.sadd("hot_files", file_id)
            with log_lock:
                alerts_log.append({"type": "hot_tier_promotion",
                                   "message": f"File {file_id[:12]} promoted to RAM cache (hot)."})
            publish_alert({"type": "hot_tier_promotion",
                           "message": f"File {file_id[:12]} promoted to RAM cache (hot)."})
    except Exception:
        set_redis(None)


# ─────────────────────────────────────────────────────────────────────────────
# Redis event loop / subscriber (reconnects instead of dying)
# ─────────────────────────────────────────────────────────────────────────────
def run_subscriber():
    print("[AI] Starting subscriber on channels: telemetry_channel, security_events")
    while True:
        client = get_redis()
        if client is None:
            client = connect_redis_fast()
            set_redis(client)
            if client is None:
                time.sleep(5)
                continue
        try:
            pubsub = client.pubsub()
            pubsub.subscribe("telemetry_channel", "security_events")
            for message in pubsub.listen():
                if message["type"] != "message":
                    continue
                try:
                    data = json.loads(message["data"])
                except Exception:
                    continue
                channel = message["channel"]
                if channel == "telemetry_channel":
                    handle_telemetry(data)
                elif channel == "security_events":
                    handle_security_event(data)
        except Exception as e:
            print(f"[AI] Subscriber crashed ({e}), reconnecting in 3s...")
            set_redis(None)
            time.sleep(3)


_telemetry_since_drift = 0


def handle_telemetry(data):
    global _telemetry_since_drift
    node = data.get("node")
    cpu = float(data.get("cpu", 0))
    ram = float(data.get("ram", 0))
    disk = float(data.get("disk", 0))
    latency = float(data.get("latency", 0))

    with log_lock:
        metrics_log.append({
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
            "node": node, "cpu": cpu, "ram": ram, "disk": disk, "latency": latency,
        })

    try:
        is_anomaly = failure_predictor.predict_anomaly(cpu, ram, disk, latency)
        health_status = "degraded" if is_anomaly else "healthy"
        explanation = failure_predictor.explain(cpu, ram, disk, latency)
        predicted_1mb = latency_predictor.predict_latency(cpu, ram, 1.0)
        predicted_10mb = latency_predictor.predict_latency(cpu, ram, 10.0)

        r = get_redis()
        if r:
            pipe = r.pipeline()
            pipe.hset("node_health_status", node, health_status)
            pipe.hset("node_predicted_latency_1mb", node, str(predicted_1mb))
            pipe.hset("node_predicted_latency_10mb", node, str(predicted_10mb))
            pipe.execute()

        if is_anomaly:
            publish_alert({
                "type": "health_anomaly",
                "node": node,
                "cpu": cpu, "ram": ram, "disk": disk, "latency": latency,
                "explanation": explanation,
                "message": f"Predictive Failure Warning: anomalous resource utilization on {node} "
                           f"(drivers: {', '.join(d['feature'] for d in explanation['top_drivers'])})",
            })

        # Drift detection every 12 telemetry messages.
        _telemetry_since_drift += 1
        if _telemetry_since_drift >= 12:
            _telemetry_since_drift = 0
            window = {}
            with log_lock:
                recent = list(metrics_log)[-60:]
            for feat in ("cpu", "ram", "disk", "latency"):
                window[feat] = [m[feat] for m in recent]
            drift = drift_detector.evaluate(window)
            r = get_redis()
            if r:
                try:
                    r.set("model_drift", json.dumps(drift))
                except Exception:
                    set_redis(None)
            if drift["drifted"] and AUTO_RETRAIN:
                now = time.time()
                with _retrain_lock:
                    if now - _last_retrain > AUTO_RETRAIN_COOLDOWN:
                        threading.Thread(target=retrain_models, daemon=True).start()
                        _last_retrain = now
    except Exception as e:
        print(f"[AI] Telemetry handling error: {e}")


def handle_security_event(data):
    event_type = data.get("event")

    if event_type == "upload":
        file_id = data.get("file_id")
        filename = data.get("filename", "unknown")
        content = data.get("content", "")
        content_b64 = data.get("content_b64")
        content_bytes = None
        if content_b64:
            try:
                content_bytes = __import__("base64").b64decode(content_b64)
            except Exception:
                content_bytes = None
        verdict = threat_analyze(content, filename=filename, content_bytes=content_bytes)
        if verdict["malicious"]:
            r = get_redis()
            if r:
                try:
                    r.sadd("blocked_files", file_id)
                except Exception:
                    set_redis(None)
            publish_alert({
                "type": "malicious_upload",
                "file_id": file_id,
                "filename": filename,
                "risk_score": verdict["risk_score"],
                "reasons": verdict["reasons"],
                "message": f"Threat blocked: '{filename}' risk {verdict['risk_score']} "
                           f"({', '.join(verdict['reasons'][:3])})",
            })

    elif event_type == "access":
        ip = data.get("ip")
        file_id = data.get("file_id")
        action = data.get("action", "access")
        is_anomaly = access_anomaly_detector.record_and_check(ip)
        if is_anomaly:
            r = get_redis()
            if r:
                try:
                    r.sadd("blocked_ips", ip)
                except Exception:
                    set_redis(None)
            publish_alert({
                "type": "ddos_anomaly",
                "ip": ip,
                "message": f"Active Defense: high-frequency burst from {ip}; IP blacklisted.",
            })
        # Hot-tier promotion on downloads (fixes dead hot-tier loop).
        if action == "download" and file_id:
            _track_and_promote_hot_file(file_id)


# ─────────────────────────────────────────────────────────────────────────────
# Flask endpoints
# ─────────────────────────────────────────────────────────────────────────────
@app.route("/health")
def health():
    r = get_redis()
    connected = False
    if r:
        try:
            connected = bool(r.ping())
        except Exception:
            connected = False
            set_redis(None)
    return jsonify({"status": "running", "redis_connected": connected}), 200


@app.route("/status")
def status():
    try:
        health_states = get_redis().hgetall("node_health_status") if get_redis() else {}
        blocked_ips = list(get_redis().smembers("blocked_ips")) if get_redis() else []
        blocked_files = list(get_redis().smembers("blocked_files")) if get_redis() else []
    except Exception:
        health_states, blocked_ips, blocked_files = {}, [], []
        set_redis(None)
    with log_lock:
        recent_metrics = list(metrics_log)
        recent_alerts = list(alerts_log)
    return jsonify({
        "node_health_states": health_states,
        "blocked_ips": blocked_ips,
        "blocked_files": blocked_files,
        "recent_telemetry": recent_metrics,
        "recent_alerts": recent_alerts,
        "drift": drift_detector.last or {
            "drift_index": 0.0, "drifted": False, "threshold": DRIFT_THRESHOLD},
        "models": {
            name: [x.version for x in registry.list(name)]
            for name in ("failure_local", "latency_local", "content_classifier")
        },
        "redis_connected": get_redis() is not None,
    }), 200


@app.route("/analyze", methods=["POST"])
def analyze():
    """Ad-hoc threat analysis (multi-signal, explainable)."""
    data = request.get_json(silent=True) or {}
    content = data.get("content", "")
    filename = data.get("filename")
    content_bytes = None
    if data.get("content_b64"):
        try:
            content_bytes = __import__("base64").b64decode(data["content_b64"])
        except Exception:
            pass
    return jsonify(threat_analyze(content, filename=filename, content_bytes=content_bytes)), 200


@app.route("/models")
def models_list():
    out = {}
    for name in ("failure_local", "latency_local", "content_classifier"):
        out[name] = [m.to_dict() for m in registry.list(name)]
    return jsonify(out), 200


@app.route("/drift")
def drift():
    return jsonify(drift_detector.last or {
        "drift_index": 0.0, "drifted": False, "threshold": DRIFT_THRESHOLD}), 200


@app.route("/retrain", methods=["POST"])
def retrain():
    return retrain_models()


@app.route("/feedback", methods=["POST"])
def feedback():
    data = request.get_json()
    if not data or "content" not in data or "label" not in data:
        return jsonify({"error": "Missing content or label"}), 400
    content = data.get("content", "").strip()
    if not content:
        return jsonify({"status": "skipped", "reason": "Empty content."}), 200
    try:
        label = int(data["label"])
        if label not in (0, 1):
            raise ValueError()
    except ValueError:
        return jsonify({"error": "Label must be 0 (benign) or 1 (suspicious)"}), 400
    global _classifier_updates
    success = security_classifier.learn_incremental(content, label)
    if success:
        _classifier_updates += 1
        if _classifier_updates % CLASSIFIER_SNAPSHOT_EVERY == 0:
            _snapshot_models()
        publish_alert({
            "type": "incremental_learning",
            "message": f"Online Learning: content classifier updated (label {label}).",
        })
        return jsonify({"status": "success", "message": "Model updated incrementally."}), 200
    return jsonify({"error": "Failed to run incremental update."}), 500


@app.route("/clear-blocks", methods=["POST"])
def clear_blocks():
    r = get_redis()
    if not r:
        return jsonify({"error": "Redis not connected"}), 503
    try:
        r.delete("blocked_ips")
        r.delete("blocked_files")
    except Exception as e:
        set_redis(None)
        return jsonify({"error": f"Redis error: {e}"}), 503
    return jsonify({"status": "cleared", "message": "All security blocks cleared."}), 200


@app.route("/metrics")
def metrics():
    with log_lock:
        metrics_count = len(metrics_log)
        alerts_count = len(alerts_log)
    r = get_redis()
    try:
        blocked_ips_count = r.scard("blocked_ips") if r else 0
        blocked_files_count = r.scard("blocked_files") if r else 0
    except Exception:
        blocked_ips_count = 0
        blocked_files_count = 0
        set_redis(None)
    drift = drift_detector.last or {"drift_index": 0.0, "drifted": False}
    lines = [
        f"# HELP fts_ai_telemetry_records_total Telemetry records in memory",
        f"# TYPE fts_ai_telemetry_records_total gauge",
        f'fts_ai_telemetry_records_total{{service="ai_analyzer"}} {metrics_count}',
        f"# HELP fts_ai_alerts_total System alerts count",
        f"# TYPE fts_ai_alerts_total counter",
        f'fts_ai_alerts_total{{service="ai_analyzer"}} {alerts_count}',
        f"# HELP fts_ai_blocked_ips_count Active blacklisted IPs",
        f"# TYPE fts_ai_blocked_ips_count gauge",
        f'fts_ai_blocked_ips_count{{service="ai_analyzer"}} {blocked_ips_count}',
        f"# HELP fts_ai_blocked_files_count Quarantined files count",
        f"# TYPE fts_ai_blocked_files_count gauge",
        f'fts_ai_blocked_files_count{{service="ai_analyzer"}} {blocked_files_count}',
        f"# HELP fts_ai_drift_index Current telemetry drift index",
        f"# TYPE fts_ai_drift_index gauge",
        f'fts_ai_drift_index{{service="ai_analyzer"}} {drift.get("drift_index", 0.0)}',
        f"# HELP fts_ai_drifted Drift threshold exceeded",
        f"# TYPE fts_ai_drifted gauge",
        f'fts_ai_drifted{{service="ai_analyzer"}} {1 if drift.get("drifted") else 0}',
    ]
    return Response("\n".join(lines) + "\n", mimetype="text/plain; version=0.0.4; charset=utf-8")


def main():
    subscriber_thread = threading.Thread(target=run_subscriber, daemon=True)
    subscriber_thread.start()
    print("[AI] Starting AI Diagnostics Server on port 5200...")
    app.run(host="0.0.0.0", port=5200, threaded=True)


if __name__ == "__main__":
    # Restore persisted models before serving (best effort).
    _restore_models()
    main()
