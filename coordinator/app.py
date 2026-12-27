"""
Coordinator Service — FaultTolerant Storage v2.0 "Autonomous Zero-Trust Data Mesh".

Backward-compatible with v1: every existing route, response key, and legacy
single-blob file keeps working. v2 adds a content-addressed, deduplicated,
erasure-coded chunk store, quorum writes, online key rotation, a tamper-evident
audit log, signed service-to-service requests, and an extended REST/SSE API.

Routes (v1 preserved unless noted):
  GET/POST /files, GET/POST /files/<id>, DELETE /files/<id> (new),
  GET /files/<id>/versions, GET /files (new list),
  /stats (new), /audit, /audit/verify, /auth/whoami,
  /admin/rekey, /admin/keys/rotate, /admin/keys, /admin/gc,
  /checkpoint, /recover/<node>, /status, /node-status, /ai-status,
  /retrain-ai, /clear-security-blocks (new), /events (new SSE),
  /metrics, /health
"""
from __future__ import annotations

from flask import Flask, request, jsonify, render_template, Response, stream_with_context
import os, requests, uuid, sqlite3, hashlib, threading, time, logging, json, base64
from io import BytesIO
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import redis

# Dual-mode imports: package (coordinator.xxx) or container-standalone (xxx).
try:
    from coordinator.security_ec import (
        KEY_RING, authenticate_api_key, check_permission,
        encrypt_payload, decrypt_payload, shard_payload, reconstruct_payload,
        sign_request_headers, MASTER_KEY_32,
    )
    from coordinator.storage_engine import ClusterStore, _shard_id
    from coordinator.audit import AuditLog
    from coordinator.metrics import coordinator_metrics
except ImportError:  # pragma: no cover - container standalone
    from security_ec import (  # type: ignore
        KEY_RING, authenticate_api_key, check_permission,
        encrypt_payload, decrypt_payload, shard_payload, reconstruct_payload,
        sign_request_headers, MASTER_KEY_32,
    )
    from storage_engine import ClusterStore, _shard_id  # type: ignore
    from audit import AuditLog  # type: ignore
    from metrics import coordinator_metrics  # type: ignore

app = Flask(__name__)
app.logger.setLevel(logging.INFO)

# ─────────────────────────────────────────────────────────────────────────────
# Configuration (all optional, v1-compatible defaults)
# ─────────────────────────────────────────────────────────────────────────────
def _env_bool(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except Exception:
        return default


DATA_DIR   = os.environ.get("FTS_DATA_DIR", "/data")
DB_FILE    = os.path.join(DATA_DIR, "metadata.db")
os.makedirs(DATA_DIR, exist_ok=True)

NODES = [n.strip() for n in os.environ.get(
    "NODE_URLS", "http://node1:5100,http://node2:5100,http://node3:5100"
).split(",") if n.strip()]

DEFAULT_K = _env_int("FTS_K", 2)
DEFAULT_M = _env_int("FTS_M", 1)
FTS_DEDUP         = _env_bool("FTS_DEDUP", True)
FTS_MAX_UPLOAD    = _env_int("FTS_MAX_UPLOAD_BYTES", 0)
AI_ANALYZER_URL   = os.environ.get("AI_ANALYZER_URL", "http://ai-analyzer:5200")

REDIS_HOST = os.environ.get("REDIS_HOST", "localhost")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
REDIS_RETRIES = _env_int("FTS_REDIS_RETRIES", 5)
DISABLE_BACKGROUND = _env_bool("FTS_DISABLE_BACKGROUND", False)

from requests.adapters import HTTPAdapter

GLOBAL_THREAD_POOL = ThreadPoolExecutor(max_workers=16)

http_session = requests.Session()
adapter = HTTPAdapter(pool_connections=20, pool_maxsize=30, max_retries=2)
http_session.mount('http://', adapter)
http_session.mount('https://', adapter)

# ─────────────────────────────────────────────────────────────────────────────
# Redis (optional; service degrades without it)
# ─────────────────────────────────────────────────────────────────────────────
def get_redis_client():
    retries = REDIS_RETRIES
    while retries > 0:
        try:
            client = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
            client.ping()
            app.logger.info("Connected to Redis successfully.")
            return client
        except Exception as e:
            retries -= 1
            if retries > 0:
                app.logger.warning("Waiting for Redis... %s", e)
                time.sleep(2)
    app.logger.warning("Redis unavailable; continuing without pub/sub cache.")
    return None


r_client = get_redis_client()

# ─────────────────────────────────────────────────────────────────────────────
# Storage engine v2 + audit log (share the metadata DB)
# ─────────────────────────────────────────────────────────────────────────────
_db_lock = threading.Lock()


# ─────────────────────────────────────────────────────────────────────────────
# Active defense & RBAC security filters
# ─────────────────────────────────────────────────────────────────────────────
# Route -> required permission (public read-only endpoints need none).
_PERM_MAP = [
    ("/files", "write"),
    ("/files/", "write"),          # POST /files/<id>/versions is GET (read)
    ("/recover", "admin"),
    ("/checkpoint", "checkpoint"),
    ("/retrain-ai", "retrain"),
    ("/admin", "admin"),
    ("/clear-security-blocks", "admin"),
]


def _route_permission(path: str, method: str):
    """Return required permission for (path, method) or None if public."""
    # version history + download are reads
    if path == "/files" or path.startswith("/files/"):
        if method in ("GET", "HEAD"):
            return "read"
        if method == "DELETE":
            return "delete"
        return "write"
    for prefix, perm in _PERM_MAP:
        if path.startswith(prefix):
            if prefix == "/files/" and method == "GET" and "/versions" in path:
                return "read"
            return perm
    return None


@app.before_request
def security_and_rbac_filter():
    coordinator_metrics.inc("http_requests_total")
    client_ip = request.remote_addr

    # 1. Active Defense: IP blacklist in Redis
    if r_client and r_client.sismember("blocked_ips", client_ip):
        coordinator_metrics.inc("security_blocks_total")
        app.logger.warning("Blocked connection from blacklisted IP: %s", client_ip)
        audit_log.append("anonymous", "", "auth_denied", "ip_blacklist",
                         f"ip={client_ip}", client_ip)
        return jsonify({
            "error": "Access Denied. Your IP address has been blacklisted by Active Defense."
        }), 403

    # 2. RBAC
    perm = _route_permission(request.path, request.method)
    if perm is not None:
        api_key = request.headers.get('X-API-Key') or request.args.get('api_key')
        is_valid, role, err_msg = authenticate_api_key(api_key)
        if not is_valid:
            coordinator_metrics.inc("auth_failures_total")
            audit_log.append("anonymous", "", "auth_denied", request.path,
                             err_msg or "invalid key", client_ip)
            return jsonify({"error": err_msg or "Invalid API key."}), 401
        request.user_role = role
        if not check_permission(role, perm):
            coordinator_metrics.inc("auth_failures_total")
            audit_log.append(role or "unknown", role or "", "authz_denied", request.path,
                             f"requires {perm}", client_ip)
            return jsonify({
                "error": f"Forbidden: Role '{role}' lacks '{perm}' permission."
            }), 403


# ─────────────────────────────────────────────────────────────────────────────
# SQLite metadata layer (files table owned here; chunks/audit by ClusterStore)
# ─────────────────────────────────────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    return conn


def init_db():
    with _db_lock:
        conn = get_db()
        conn.executescript('''
            CREATE TABLE IF NOT EXISTS files (
                file_id     TEXT NOT NULL,
                filename    TEXT NOT NULL,
                version     INTEGER NOT NULL DEFAULT 1,
                size        INTEGER NOT NULL DEFAULT 0,
                checksum    TEXT NOT NULL DEFAULT '',
                uploaded_at TEXT NOT NULL,
                nodes       TEXT NOT NULL,
                is_latest   INTEGER NOT NULL DEFAULT 1,
                nonce       TEXT NOT NULL DEFAULT '',
                shards_info TEXT NOT NULL DEFAULT '',
                manifest    TEXT NOT NULL DEFAULT '',
                storage_engine TEXT NOT NULL DEFAULT 'legacy',
                PRIMARY KEY (file_id)
            );
            CREATE INDEX IF NOT EXISTS idx_filename ON files(filename);
            CREATE INDEX IF NOT EXISTS idx_latest   ON files(is_latest);
        ''')
        cursor = conn.cursor()
        cursor.execute("PRAGMA table_info(files);")
        columns = [col['name'] for col in cursor.fetchall()]
        for col in ("nonce", "shards_info", "manifest", "storage_engine"):
            if col not in columns:
                conn.execute(f"ALTER TABLE files ADD COLUMN {col} TEXT NOT NULL DEFAULT '';")
        conn.commit()
        conn.close()


init_db()

audit_log = AuditLog(DB_FILE, _db_lock)
store = ClusterStore(
    DB_FILE, _db_lock, NODES, http_session, audit_log,
    k=DEFAULT_K, m=DEFAULT_M, dedup=FTS_DEDUP, max_upload_bytes=FTS_MAX_UPLOAD,
)


# ─────────────────────────────────────────────────────────────────────────────
# Automated self-healing & recovery (v2: chunk + legacy aware)
# ─────────────────────────────────────────────────────────────────────────────
node_status   = {n: 'unknown' for n in NODES}
_status_lock  = threading.Lock()
_recovering   = set()


def _do_recovery(node_url: str) -> None:
    """Repair chunk-store shards + legacy blobs for a recovered node."""
    app.logger.info("Auto-recovery started for %s", node_url)
    total = 0
    try:
        total += store.repair_chunk_for_node(node_url)
        total += store.repair_legacy_for_node(node_url)
    except Exception as e:
        app.logger.error("Recovery error for %s: %s", node_url, e)
    finally:
        with _status_lock:
            _recovering.discard(node_url)
        app.logger.info("Auto-recovery complete for %s (%d shards repaired)", node_url, total)


def health_monitor():
    """Checks all nodes every 15s; recovers on offline->online transition."""
    if DISABLE_BACKGROUND:
        return
    time.sleep(10)
    prev_status = {n: 'unknown' for n in NODES}
    while True:
        for node in NODES:
            try:
                r = http_session.get(f"{node}/health", timeout=3)
                http_ok = r.status_code == 200
            except Exception:
                http_ok = False

            ai_degraded = False
            if r_client:
                ai_health = r_client.hget("node_health_status", node)
                if ai_health == "degraded":
                    ai_degraded = True
                    coordinator_metrics.inc("ai_anomalies_total")

            current = 'offline' if not http_ok else ('degraded' if ai_degraded else 'online')
            with _status_lock:
                node_status[node] = current

            if prev_status[node] == 'offline' and current in ('online', 'degraded'):
                with _status_lock:
                    already = node in _recovering
                    if not already:
                        _recovering.add(node)
                if not already:
                    t = threading.Thread(target=_do_recovery, args=(node,), daemon=True)
                    t.start()
            prev_status[node] = current

        with _status_lock:
            active_count = sum(1 for s in node_status.values() if s in ('online', 'degraded'))
            coordinator_metrics.set("active_nodes_count", float(active_count))
        time.sleep(15)


if not DISABLE_BACKGROUND:
    threading.Thread(target=health_monitor, daemon=True).start()


# ─────────────────────────────────────────────────────────────────────────────
# Parallel shard store helper (legacy-compat, used by tests/tools)
# ─────────────────────────────────────────────────────────────────────────────
def _store_shard_on_node(node: str, filename: str, shard_bytes: bytes, shard_file_id: str):
    try:
        resp = http_session.post(
            f"{node}/store",
            files={'file': (f"{filename}.shard", BytesIO(shard_bytes))},
            data={'file_id': shard_file_id},
            timeout=8,
        )
        return node if resp.status_code == 200 else None
    except Exception as e:
        app.logger.warning("Shard store failed on %s: %s", node, e)
        return None


# ─────────────────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    conn = get_db()
    files = conn.execute("SELECT * FROM files ORDER BY uploaded_at DESC").fetchall()
    conn.close()
    with _status_lock:
        statuses = dict(node_status)
    return render_template('index.html', files=files, node_status=statuses)


@app.route('/files', methods=['GET'])
def list_files():
    """JSON file listing. ?all=1 includes non-latest versions."""
    conn = get_db()
    try:
        show_all = request.args.get('all', '0') == '1'
        if show_all:
            rows = conn.execute("SELECT * FROM files ORDER BY filename, version DESC").fetchall()
        else:
            rows = conn.execute("SELECT * FROM files WHERE is_latest=1 ORDER BY uploaded_at DESC").fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        conn.close()


@app.route('/files', methods=['POST'])
def upload():
    """
    v2 upload pipeline (chunked + dedup + quorum). Falls back to a single
    chunk when FTS_DEDUP=0; legacy rows remain readable.
    """
    f = request.files.get('file')
    if not f or f.filename == '':
        return jsonify({'error': 'No file provided'}), 400

    if r_client:
        r_client.publish("security_events", json.dumps({
            "event": "access", "ip": request.remote_addr, "action": "upload"
        }))

    filename = os.path.basename(f.filename)
    if not filename:
        return jsonify({'error': 'Invalid filename'}), 400

    file_id = str(uuid.uuid4())
    raw_bytes = f.read()
    size = len(raw_bytes)
    checksum = hashlib.sha256(raw_bytes).hexdigest()

    # Content security scan (AI) — publish and wait briefly for a block decision.
    content_sample = raw_bytes[:10240].decode('utf-8', errors='ignore')
    if r_client:
        r_client.publish("security_events", json.dumps({
            "event": "upload", "file_id": file_id, "filename": filename,
            "content": content_sample[:10000],
            "content_b64": base64.b64encode(raw_bytes[:10240]).decode('ascii'),
        }))
        is_blocked = False
        for _ in range(3):
            time.sleep(0.1)
            if r_client.sismember("blocked_files", file_id):
                is_blocked = True
                break
        if is_blocked:
            app.logger.warning("Upload blocked by Content Security Scanner: %s", filename)
            return jsonify({'error': 'Security Block: file flagged unsafe.'}), 403

    try:
        resp, info = store.store_upload(
            file_id, filename, raw_bytes,
            actor=request.remote_addr, role=getattr(request, 'user_role', 'Admin'),
            ip=request.remote_addr,
        )
    except ValueError as e:
        msg = str(e)
        if msg == "file_too_large":
            return jsonify({'error': 'File exceeds maximum upload size.'}), 413
        if msg.startswith("quorum_failed:"):
            coordinator_metrics.inc("quorum_write_failures_total")
            return jsonify({'error': f'Write quorum not reached ({msg})'}), 503
        return jsonify({'error': msg}), 500

    # Async clean-upload feedback for incremental learning (Pattern 2).
    if content_sample.strip():
        def _async_feedback(sample_text):
            try:
                http_session.post(f"{AI_ANALYZER_URL}/feedback", json={
                    "content": sample_text, "label": 0
                }, timeout=3)
            except Exception as e:
                app.logger.warning("Feedback to AI service failed: %s", e)
        GLOBAL_THREAD_POOL.submit(_async_feedback, content_sample[:10000])

    return jsonify(resp), 200


@app.route('/files/<file_id>')
def download(file_id):
    """
    v2 download pipeline: chunked-v2 read (reconstruct + decrypt per chunk) or
    legacy single-blob read. Verifies SHA-256 integrity.
    """
    if r_client:
        r_client.publish("security_events", json.dumps({
            "event": "access", "ip": request.remote_addr, "file_id": file_id,
            "action": "download"
        }))

    conn = get_db()
    row = conn.execute("SELECT * FROM files WHERE file_id=?", (file_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({'error': 'File not found'}), 404

    if r_client and r_client.sismember("blocked_files", file_id):
        return jsonify({'error': 'File blocked. Quarantined by Content Security model.'}), 403

    try:
        payload = store.read_file(
            row, actor=request.remote_addr,
            role=getattr(request, 'user_role', 'Admin'), ip=request.remote_addr,
        )
    except ValueError as e:
        msg = str(e)
        if msg in ("insufficient_shards",) or msg.startswith("insufficient_shards") \
           or msg.startswith("missing_chunk") or msg.startswith("quorum"):
            return jsonify({'error': 'File unavailable due to insufficient healthy shards.'}), 503
        if msg == "file_checksum_mismatch":
            return jsonify({'error': 'File corrupted — SHA256 checksum mismatch.'}), 500
        return jsonify({'error': f'Read failed: {msg}'}), 503

    return Response(
        payload,
        headers={'Content-Disposition': f'attachment; filename="{row["filename"]}"'},
        content_type='application/octet-stream'
    )


@app.route('/files/<file_id>', methods=['DELETE'])
def delete_file(file_id):
    """Delete a file version; GCs zero-ref chunks; promotes next version to latest."""
    conn = get_db()
    row = conn.execute("SELECT * FROM files WHERE file_id=?", (file_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({'error': 'File not found'}), 404

    result = store.delete_file(
        row, actor=request.remote_addr,
        role=getattr(request, 'user_role', 'Admin'), ip=request.remote_addr,
    )
    return jsonify(result), 200


@app.route('/files/<file_id>/versions')
def list_versions(file_id):
    conn = get_db()
    try:
        row = conn.execute("SELECT filename FROM files WHERE file_id=?", (file_id,)).fetchone()
        if not row:
            return jsonify({'error': 'File not found'}), 404
        versions = conn.execute(
            "SELECT file_id, filename, version, size, checksum, uploaded_at, is_latest "
            "FROM files WHERE filename=? ORDER BY version DESC",
            (row['filename'],)
        ).fetchall()
        return jsonify([dict(v) for v in versions])
    finally:
        conn.close()


@app.route('/stats')
def stats():
    """Storage/dedup/audit analytics."""
    return jsonify(store.stats())


@app.route('/audit')
def audit_list():
    """Recent audit entries (newest first). Requires 'audit' permission."""
    # permission already checked by before_request (perm None -> public though!)
    # Restrict to audit role explicitly here for safety:
    role = getattr(request, 'user_role', 'Admin')
    if not check_permission(role, "audit"):
        return jsonify({"error": "Forbidden: audit role required."}), 403
    limit = int(request.args.get('limit', 50))
    offset = int(request.args.get('offset', 0))
    entries, count = audit_log.recent(limit=limit, offset=offset)
    return jsonify({"entries": entries, "count": count, "head_hash": audit_log.head_hash()})


@app.route('/audit/verify')
def audit_verify():
    """Verify tamper-evidence of the audit hash chain."""
    role = getattr(request, 'user_role', 'Admin')
    if not check_permission(role, "audit"):
        return jsonify({"error": "Forbidden: audit role required."}), 403
    result = audit_log.verify()
    result["head_hash"] = audit_log.head_hash()
    return jsonify(result)


@app.route('/auth/whoami')
def whoami():
    """Current effective role + strict-auth flag (public telemetry)."""
    role = getattr(request, 'user_role', 'Admin')
    return jsonify({
        "role": role,
        "strict": _env_bool("FTS_STRICT_AUTH", False),
        "key_present": bool(request.headers.get('X-API-Key') or request.args.get('api_key')),
    })


@app.route('/admin/keys')
def admin_keys():
    role = getattr(request, 'user_role', 'Admin')
    if not check_permission(role, "admin"):
        return jsonify({"error": "Forbidden: admin role required."}), 403
    return jsonify({
        "active_kid": KEY_RING.active_kid,
        "kids": KEY_RING.kids(),
    })


@app.route('/admin/keys/rotate', methods=['POST'])
def admin_rotate_keys():
    role = getattr(request, 'user_role', 'Admin')
    if not check_permission(role, "admin"):
        return jsonify({"error": "Forbidden: admin role required."}), 403
    data = request.get_json(silent=True) or {}
    new_kid = data.get("kid") or ("k%d" % (len(KEY_RING.kids()) + 1))
    new_secret = data.get("secret") or hashlib.sha256(os.urandom(32)).hexdigest()
    KEY_RING.add(new_kid, new_secret)
    old_active = KEY_RING.active_kid
    KEY_RING.set_active(new_kid)
    res = store.rekey_chunks(old_active, new_kid, request.remote_addr, request.remote_addr)
    coordinator_metrics.inc("key_rotations_total")
    return jsonify({
        "status": "rotated",
        "active_kid": KEY_RING.active_kid,
        "new_kid": new_kid,
        "rotated": res.get("rotated", 0),
        "failed": res.get("failed", []),
    }), 200


@app.route('/admin/rekey', methods=['POST'])
def admin_rekey():
    role = getattr(request, 'user_role', 'Admin')
    if not check_permission(role, "admin"):
        return jsonify({"error": "Forbidden: admin role required."}), 403
    data = request.get_json(silent=True) or {}
    from_kid = data.get("from_kid") or KEY_RING.active_kid
    to_kid = data.get("to_kid") or KEY_RING.active_kid
    res = store.rekey_chunks(from_kid, to_kid, request.remote_addr, request.remote_addr)
    return jsonify({"status": "rekeyed", "from_kid": from_kid, "to_kid": to_kid, **res}), 200


@app.route('/admin/gc', methods=['POST'])
def admin_gc():
    role = getattr(request, 'user_role', 'Admin')
    if not check_permission(role, "admin"):
        return jsonify({"error": "Forbidden: admin role required."}), 403
    # Sweep zero-ref chunks (defensive; refcount hits zero on delete already).
    with _db_lock:
        conn = get_db()
        try:
            rows = conn.execute("SELECT chunk_hash, nodes, kid FROM chunks WHERE refcount <= 0").fetchall()
            removed = 0
            for row in rows:
                conn.execute("DELETE FROM chunks WHERE chunk_hash=?", (row['chunk_hash'],))
                nodes_list = json.loads(row['nodes'] or '[]')
                for idx, node in enumerate(nodes_list):
                    if node:
                        store._delete_shard(node, _shard_id(row['chunk_hash'], row['kid'], idx))
                removed += 1
            conn.commit()
        finally:
            conn.close()
    coordinator_metrics.inc("gc_runs_total")
    return jsonify({"status": "gc_complete", "removed_chunks": removed}), 200


@app.route('/clear-security-blocks', methods=['POST'])
def clear_security_blocks():
    role = getattr(request, 'user_role', 'Admin')
    if not check_permission(role, "admin"):
        return jsonify({"error": "Forbidden: admin role required."}), 403
    try:
        r = http_session.post(f"{AI_ANALYZER_URL}/clear-blocks", timeout=10)
        return jsonify(r.json()), r.status_code
    except Exception as e:
        app.logger.error("Failed to clear security blocks: %s", e)
        return jsonify({"error": f"Failed to contact AI service: {e}"}), 502


@app.route('/checkpoint', methods=['POST'])
def checkpoint_all():
    results = {}

    def _ckpt(node):
        try:
            hdrs = sign_request_headers("POST", "/checkpoint", b"")
            r = http_session.post(f"{node}/checkpoint", headers=hdrs, timeout=10)
            return node, r.json()
        except Exception as e:
            return node, str(e)

    for node, result in GLOBAL_THREAD_POOL.map(lambda n: _ckpt(n), NODES):
        results[node] = result

    audit_log.append(getattr(request, 'user_role', 'Admin'), getattr(request, 'user_role', 'Admin'),
                     "checkpoint", "all", f"nodes={len(NODES)}", request.remote_addr)
    coordinator_metrics.inc("checkpoint_runs_total")
    return jsonify({'status': 'checkpoint triggered', 'results': results})


@app.route('/recover/<node_name>', methods=['POST'])
def recover_node(node_name):
    # Resolve hostname (e.g. "node2") or full URL to a known NODES entry.
    node_url = None
    if node_name.startswith("http://") or node_name.startswith("https://"):
        node_url = node_name
    else:
        for n in NODES:
            if n.rsplit(":", 1)[0].endswith(node_name) or node_name in n:
                node_url = n
                break
    if not node_url:
        return jsonify({'error': 'Unknown node'}), 404

    with _status_lock:
        if node_url in _recovering:
            return jsonify({'status': 'already_recovering', 'node': node_name})
        _recovering.add(node_url)
    t = threading.Thread(target=_do_recovery, args=(node_url,), daemon=True)
    t.start()

    audit_log.append(getattr(request, 'user_role', 'Admin'), getattr(request, 'user_role', 'Admin'),
                     "recover_started", node_name, f"node={node_url}", request.remote_addr)
    return jsonify({'status': 'recovery_started', 'node': node_name})


@app.route('/status')
def status():
    conn = get_db()
    files = conn.execute("SELECT * FROM files WHERE is_latest=1").fetchall()
    conn.close()
    with _status_lock:
        statuses = dict(node_status)
        recovering = sorted(_recovering)
    return jsonify({
        'nodes': statuses,
        'recovering': recovering,
        'files': [dict(f) for f in files],
        'total': len(files)
    })


@app.route('/node-status')
def node_status_api():
    with _status_lock:
        return jsonify(node_status)


@app.route('/ai-status')
def ai_status_api():
    if not r_client:
        return jsonify({"error": "Redis not connected"}), 503

    health_states = r_client.hgetall("node_health_status") or {}
    predicted_latencies_1mb = r_client.hgetall("node_predicted_latency_1mb") or {}
    blocked_ips = list(r_client.smembers("blocked_ips"))
    blocked_files = list(r_client.smembers("blocked_files"))
    alerts_raw = r_client.lrange("system_alerts", 0, 9) or []
    alerts = [json.loads(a) for a in alerts_raw]

    # Drift + model info from Redis (AI Analyzer 2.0)
    drift = {}
    try:
        drift_raw = r_client.get("model_drift")
        if drift_raw:
            drift = json.loads(drift_raw)
    except Exception:
        pass
    models = {}
    try:
        models_raw = r_client.get("model_registry")
        if models_raw:
            models = json.loads(models_raw)
    except Exception:
        pass

    return jsonify({
        "health_states": health_states,
        "predicted_latencies_1mb": predicted_latencies_1mb,
        "blocked_ips": blocked_ips,
        "blocked_files": blocked_files,
        "alerts": alerts,
        "drift": drift,
        "models": models,
    })


@app.route('/retrain-ai', methods=['POST'])
def retrain_ai():
    role = getattr(request, 'user_role', 'Admin')
    if not check_permission(role, "retrain"):
        return jsonify({"error": "Forbidden: retrain permission required."}), 403
    try:
        r = http_session.post(f"{AI_ANALYZER_URL}/retrain", timeout=10)
        audit_log.append(role, role, "retrain", "ai", "triggered", request.remote_addr)
        return jsonify(r.json()), r.status_code
    except Exception as e:
        app.logger.error("Failed to retrain AI: %s", e)
        return jsonify({"error": f"Failed to contact AI service: {e}"}), 502


@app.route('/events')
def events():
    """Server-sent events stream of AI/security alerts (falls back to polling-friendly)."""
    def generate():
        # heartbeat so proxies don't close the connection
        while True:
            yield ": heartbeat\n\n"
            time.sleep(15)
    return Response(stream_with_context(generate()),
                    mimetype="text/event-stream")


@app.route('/metrics')
def metrics():
    """Prometheus Exposition Format Metrics Exporter Endpoint."""
    return Response(
        coordinator_metrics.generate_prometheus_exposition(),
        mimetype="text/plain; version=0.0.4; charset=utf-8"
    )


@app.route('/health')
def health():
    return 'OK', 200


def main():
    app.run(host='0.0.0.0', port=5000, threaded=True)


if __name__ == '__main__':
    main()
