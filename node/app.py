"""
Node Service — FaultTolerant Storage v2.

Per-node shard store with:
  * SQLite metadata + SHA-256 integrity verification on retrieve
  * RAM hot-tiering (LRU, bounded by item count AND bytes)
  * Telemetry publishing to Redis
  * HMAC-signed inbound requests from the coordinator (FTS_CLUSTER_SECRET)
  * DELETE /store/<shard_id> for GC / rekey cleanup
  * Env-driven data dir and port for testability
"""
from __future__ import annotations

from flask import Flask, request, jsonify, send_file, Response
import os, sqlite3, hashlib, threading, time, logging, json, re
from io import BytesIO
from datetime import datetime
import redis
import psutil
from collections import OrderedDict

app = Flask(__name__)
app.logger.setLevel(logging.INFO)

# ─────────────────────────────────────────────────────────────────────────────
# Configuration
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


DATA_DIR  = os.environ.get("FTS_DATA_DIR", "/data")
PORT      = int(os.environ.get("PORT", "5100"))
os.makedirs(DATA_DIR, exist_ok=True)

DB_FILE   = os.path.join(DATA_DIR, 'node_meta.db')
_db_lock  = threading.Lock()

NODE_URL  = os.environ.get("NODE_URL", f"http://localhost:{PORT}")
REDIS_HOST = os.environ.get("REDIS_HOST", "localhost")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
DISABLE_BACKGROUND = _env_bool("FTS_DISABLE_BACKGROUND", False)

# Rolling average latency tracking for telemetry
_latency_lock = threading.Lock()
_latencies = []

# In-memory RAM Cache for Intelligent Hot-Tiering (LRU, item + byte bounded)
MAX_RAM_CACHE_ITEMS  = _env_int("MAX_RAM_CACHE_ITEMS", 100)
MAX_RAM_CACHE_BYTES  = _env_int("MAX_RAM_CACHE_BYTES", 268435456)  # 256 MiB
_ram_cache           = OrderedDict()
_ram_cache_bytes     = 0
_cache_lock          = threading.Lock()

# Redis reconnect lock
_redis_lock = threading.Lock()

# Request-signing verification middleware (coordinator -> node)
try:
    from node import security as node_security  # package mode
except ImportError:  # container-standalone: python app.py from node/ dir
    import security as node_security  # type: ignore  # noqa: E402


# ─────────────────────────────────────────────────────────────────────────────
# Redis Client
# ─────────────────────────────────────────────────────────────────────────────
def get_redis_client():
    try:
        client = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
        client.ping()
        return client
    except Exception:
        return None


r_client = get_redis_client()


# ─────────────────────────────────────────────────────────────────────────────
# Request signing middleware
# ─────────────────────────────────────────────────────────────────────────────
@app.before_request
def _verify_signed_request():
    result = node_security.verify_signed_request()
    if result is not None:
        return result


# ─────────────────────────────────────────────────────────────────────────────
# SQLite Metadata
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
                file_id     TEXT PRIMARY KEY,
                filename    TEXT NOT NULL,
                path        TEXT NOT NULL,
                size        INTEGER NOT NULL DEFAULT 0,
                checksum    TEXT NOT NULL DEFAULT '',
                stored_at   TEXT NOT NULL
            );
        ''')
        conn.commit()
        conn.close()


init_db()


# ─────────────────────────────────────────────────────────────────────────────
# Telemetry Streaming Daemon
# ─────────────────────────────────────────────────────────────────────────────
def telemetry_publisher():
    """Background thread that streams node performance metrics to Redis every 5s."""
    if DISABLE_BACKGROUND:
        return
    time.sleep(5)
    while True:
        global r_client
        if not r_client:
            with _redis_lock:
                if not r_client:
                    r_client = get_redis_client()

        try:
            try:
                cpu  = psutil.cpu_percent()
                ram  = psutil.virtual_memory().percent
                disk = psutil.disk_usage(DATA_DIR).percent
            except Exception:
                cpu, ram, disk = 15.0, 45.0, 30.0

            conn = get_db()
            count       = conn.execute("SELECT COUNT(*) as c FROM files").fetchone()['c']
            total_bytes = conn.execute("SELECT SUM(size) as s FROM files").fetchone()['s'] or 0
            conn.close()

            with _latency_lock:
                avg_lat = sum(_latencies) / len(_latencies) if _latencies else 0.05

            with _cache_lock:
                cache_items = len(_ram_cache)
                cache_bytes = _ram_cache_bytes

            if r_client:
                payload = {
                    "node": NODE_URL, "cpu": cpu, "ram": ram, "disk": disk,
                    "latency": avg_lat, "file_count": count, "total_bytes": total_bytes,
                    "cache_items": cache_items, "cache_bytes": cache_bytes,
                }
                r_client.publish("telemetry_channel", json.dumps(payload))
        except Exception as e:
            app.logger.error("Telemetry publisher error: %s", e)

        time.sleep(5)


if not DISABLE_BACKGROUND:
    t = threading.Thread(target=telemetry_publisher, daemon=True)
    t.start()


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────
_SAFE_NAME = re.compile(r'[^A-Za-z0-9._-]')


def _safe_filename(filename: str) -> str:
    """Sanitize an uploaded filename to a single safe path component."""
    name = os.path.basename(filename or "shard")
    name = _SAFE_NAME.sub('_', name)
    return name or "shard"


def _cache_put(file_id: str, data: bytes) -> None:
    global _ram_cache_bytes
    with _cache_lock:
        # evict LRU until within both bounds
        while (_ram_cache and
               (len(_ram_cache) >= MAX_RAM_CACHE_ITEMS or
                _ram_cache_bytes + len(data) > MAX_RAM_CACHE_BYTES)):
            _, old = _ram_cache.popitem(last=False)
            _ram_cache_bytes -= len(old)
        _ram_cache[file_id] = data
        _ram_cache.move_to_end(file_id)
        _ram_cache_bytes += len(data)


def _cache_get(file_id: str):
    with _cache_lock:
        if file_id in _ram_cache:
            _ram_cache.move_to_end(file_id)
            return _ram_cache[file_id]
    return None


def _cache_remove(file_id: str) -> None:
    global _ram_cache_bytes
    with _cache_lock:
        if file_id in _ram_cache:
            _ram_cache_bytes -= len(_ram_cache[file_id])
            _ram_cache.pop(file_id, None)


# ─────────────────────────────────────────────────────────────────────────────
# Store file on node (signed by coordinator)
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/store', methods=['POST'])
def store():
    file    = request.files.get('file')
    file_id = request.form.get('file_id')
    if not file or not file_id:
        return jsonify({'error': 'Missing file or file_id'}), 400

    filename = _safe_filename(file.filename)
    filepath = os.path.join(DATA_DIR, f"{file_id}_{filename}")

    sha256 = hashlib.sha256()
    size = 0
    with open(filepath, 'wb') as out:
        while True:
            chunk = file.read(65536)
            if not chunk:
                break
            out.write(chunk)
            sha256.update(chunk)
            size += len(chunk)

    checksum = sha256.hexdigest()

    with _db_lock:
        conn = get_db()
        conn.execute('''
            INSERT INTO files (file_id, filename, path, size, checksum, stored_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(file_id) DO UPDATE SET
                path=excluded.path, size=excluded.size,
                checksum=excluded.checksum, stored_at=excluded.stored_at
        ''', (file_id, filename, filepath, size, checksum,
              datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')))
        conn.commit()
        conn.close()

    _cache_remove(file_id)

    return jsonify({
        'status': 'stored', 'file': filename, 'size': size, 'checksum': checksum
    }), 200


# ─────────────────────────────────────────────────────────────────────────────
# Retrieve file (RAM hot tier + disk + SHA-256 verify)
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/store/<file_id>', methods=['GET'])
def retrieve(file_id):
    start_time = time.time()

    conn = get_db()
    row = conn.execute("SELECT * FROM files WHERE file_id=?", (file_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({'error': 'File not found'}), 404

    # 1. RAM cache (hot tier)
    file_data = _cache_get(file_id)
    if file_data is not None:
        elapsed = time.time() - start_time
        with _latency_lock:
            _latencies.append(elapsed)
            if len(_latencies) > 20:
                _latencies.pop(0)
        return send_file(BytesIO(file_data), download_name=row['filename'], as_attachment=True)

    # 2. Disk
    if not os.path.exists(row['path']):
        return jsonify({'error': 'File missing on disk'}), 503

    with open(row['path'], 'rb') as f:
        file_bytes = f.read()

    sha256 = hashlib.sha256()
    sha256.update(file_bytes)
    actual_checksum = sha256.hexdigest()
    if actual_checksum != row['checksum']:
        app.logger.error("Integrity failure for %s: expected %s got %s",
                         file_id, row['checksum'], actual_checksum)
        return jsonify({'error': 'File corrupted — checksum mismatch'}), 500

    # 3. Hot-tier promotion (analyzer marks file_id in 'hot_files' set)
    is_hot = False
    if r_client:
        try:
            if r_client.sismember("hot_files", file_id):
                is_hot = True
        except Exception:
            pass

    if is_hot:
        _cache_put(file_id, file_bytes)
        app.logger.info("Intelligent Tiering: Promoted file %s to RAM cache.", row['filename'])

    elapsed = time.time() - start_time
    with _latency_lock:
        _latencies.append(elapsed)
        if len(_latencies) > 20:
            _latencies.pop(0)

    return send_file(BytesIO(file_bytes), download_name=row['filename'], as_attachment=True)


# ─────────────────────────────────────────────────────────────────────────────
# Delete shard (GC / rekey cleanup, signed)
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/store/<file_id>', methods=['DELETE'])
def delete_store(file_id):
    with _db_lock:
        conn = get_db()
        row = conn.execute("SELECT path FROM files WHERE file_id=?", (file_id,)).fetchone()
        if row:
            conn.execute("DELETE FROM files WHERE file_id=?", (file_id,))
            conn.commit()
        conn.close()
    _cache_remove(file_id)
    try:
        if row and os.path.exists(row['path']):
            os.remove(row['path'])
    except Exception as e:
        app.logger.warning("Delete disk file %s failed: %s", file_id, e)
    return jsonify({'status': 'deleted', 'file_id': file_id}), 200


# ─────────────────────────────────────────────────────────────────────────────
# Checkpoint
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/checkpoint', methods=['POST'])
def checkpoint():
    timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
    ckpt_file = os.path.join(DATA_DIR, f"checkpoint_{timestamp}.json")

    conn = get_db()
    rows = conn.execute("SELECT * FROM files").fetchall()
    conn.close()

    snapshot = {
        row['file_id']: {
            'filename': row['filename'], 'path': row['path'],
            'size': row['size'], 'checksum': row['checksum'],
            'stored_at': row['stored_at'],
        } for row in rows
    }
    with open(ckpt_file, 'w') as f:
        json.dump(snapshot, f, indent=2)

    return jsonify({
        'status': 'checkpoint saved', 'file': ckpt_file,
        'timestamp': timestamp, 'files': len(snapshot)
    })


# ─────────────────────────────────────────────────────────────────────────────
# Health & stats
# ─────────────────────────────────────────────────────────────────────────────
@app.route('/health')
def health():
    return 'OK', 200


@app.route('/metrics')
def metrics():
    """Prometheus Exposition Format Metrics for Storage Node."""
    conn = get_db()
    count = conn.execute("SELECT COUNT(*) as c FROM files").fetchone()['c']
    total = conn.execute("SELECT SUM(size) as s FROM files").fetchone()['s'] or 0
    conn.close()

    with _cache_lock:
        cache_count = len(_ram_cache)
        cache_bytes = _ram_cache_bytes

    metrics_text = (
        f"# HELP fts_node_shards_total Total storage shards stored\n"
        f"# TYPE fts_node_shards_total counter\n"
        f'fts_node_shards_total{{node="{NODE_URL}"}} {count}\n'
        f"# HELP fts_node_bytes_total Total bytes stored\n"
        f"# TYPE fts_node_bytes_total counter\n"
        f'fts_node_bytes_total{{node="{NODE_URL}"}} {total}\n'
        f"# HELP fts_node_ram_cache_items RAM cache items count\n"
        f"# TYPE fts_node_ram_cache_items gauge\n"
        f'fts_node_ram_cache_items{{node="{NODE_URL}"}} {cache_count}\n'
        f"# HELP fts_node_ram_cache_bytes RAM cache bytes used\n"
        f"# TYPE fts_node_ram_cache_bytes gauge\n"
        f'fts_node_ram_cache_bytes{{node="{NODE_URL}"}} {cache_bytes}\n'
    )
    return Response(metrics_text, mimetype="text/plain; version=0.0.4; charset=utf-8")


def main():
    app.run(host='0.0.0.0', port=PORT, threaded=True)


if __name__ == '__main__':
    main()
