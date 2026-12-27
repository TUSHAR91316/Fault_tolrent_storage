"""
ClusterStore — FaultVault v2 storage engine.

Content-addressed, deduplicated, erasure-coded chunk store layered on top of the
coordinator's SQLite metadata DB and the storage nodes.

Key design points:
  * Files are split into content-defined chunks (chunker.iter_chunks).
  * Each unique chunk is stored once (content id = SHA-256 of plaintext),
    encrypted per-chunk under a HKDF-derived key bound to (kid, chunk hash).
  * Each chunk is Reed-Solomon sharded (k data + m parity) and written to >= k
    distinct nodes (quorum). A write succeeds only if quorum is reached.
  * Refs are reference-counted; deletes GC zero-ref chunks (incl. shards on nodes).
  * Legacy v1 single-blob files (storage_engine == 'legacy') remain fully
    serviceable through the same read/repair/delete paths.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import threading
import time
from typing import Dict, List, Optional, Tuple

import requests

from . import chunker
from .security_ec import (
    KEY_RING,
    encrypt_chunk,
    decrypt_chunk,
    shard_payload,
    reconstruct_payload,
    decrypt_payload,
    sign_request_headers,
)
from .audit import AuditLog

try:
    from .metrics import coordinator_metrics
except ImportError:  # container standalone
    from metrics import coordinator_metrics  # type: ignore


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())


def _shard_id(chunk_hash: str, kid: str, idx: int) -> str:
    """Path-safe shard id (no colons). kid slugged for filesystem safety."""
    slug = "".join(c if (c.isalnum() or c in "-_") else "-" for c in kid)
    return f"{chunk_hash}_{slug}_s{idx}"


class ClusterStore:
    def __init__(
        self,
        db_path: str,
        db_lock: threading.Lock,
        nodes: List[str],
        http_session: requests.Session,
        audit: AuditLog,
        k: int = 2,
        m: int = 1,
        dedup: bool = True,
        max_upload_bytes: int = 0,
    ) -> None:
        self.db_path = db_path
        self._db_lock = db_lock
        self.nodes = list(nodes)
        self.http = http_session
        self.audit = audit
        self.k = k
        self.m = m
        self.dedup = dedup
        self.max_upload_bytes = max_upload_bytes
        self._init_schema()

    # ------------------------------------------------------------------ schema
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS chunks (
                        chunk_hash TEXT PRIMARY KEY,
                        size       INTEGER NOT NULL,
                        k          INTEGER NOT NULL,
                        m          INTEGER NOT NULL,
                        kid        TEXT NOT NULL,
                        nonce      TEXT NOT NULL,
                        nodes      TEXT NOT NULL,
                        refcount   INTEGER NOT NULL DEFAULT 1,
                        created_at TEXT NOT NULL
                    );
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_chunks_kid ON chunks(kid);")
                # migrate files table for v2 (idempotent)
                cols = [c["name"] for c in conn.execute("PRAGMA table_info(files);").fetchall()]
                if "manifest" not in cols:
                    conn.execute("ALTER TABLE files ADD COLUMN manifest TEXT NOT NULL DEFAULT '';")
                if "storage_engine" not in cols:
                    conn.execute(
                        "ALTER TABLE files ADD COLUMN storage_engine TEXT NOT NULL DEFAULT 'legacy';"
                    )
                # audit log lives in the same metadata DB for single-source stats
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_log (
                        seq        INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts         TEXT NOT NULL,
                        actor      TEXT NOT NULL,
                        role       TEXT NOT NULL,
                        action     TEXT NOT NULL DEFAULT '',
                        resource   TEXT NOT NULL DEFAULT '',
                        detail     TEXT NOT NULL DEFAULT '',
                        ip         TEXT NOT NULL DEFAULT '',
                        prev_hash  TEXT NOT NULL,
                        entry_hash TEXT NOT NULL
                    );
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor);"
                )
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------------ node io
    def _node_for(self, idx: int, tried: set) -> Optional[str]:
        """Preferred node for shard index, rotating through candidates."""
        n = len(self.nodes)
        if n == 0:
            return None
        start = idx % n
        order = [self.nodes[(start + off) % n] for off in range(n)]
        for node in order:
            if node not in tried:
                return node
        return None

    def _candidate_nodes(self, idx: int, exclude: set) -> List[str]:
        n = len(self.nodes)
        if n == 0:
            return []
        start = idx % n
        order = [self.nodes[(start + off) % n] for off in range(n)]
        return [nd for nd in order if nd not in exclude]

    def _put_shard(self, node: str, shard_id: str, data: bytes,
                   filename: str, timeout: int = 8) -> bool:
        try:
            req = requests.Request(
                "POST", f"{node}/store",
                files={"file": (f"{filename}.shard", data)},
                data={"file_id": shard_id},
            )
            prepared = req.prepare()
            body = prepared.body or b""
            hdrs = sign_request_headers("POST", "/store", body)
            prepared.headers.update(hdrs)
            resp = self.http.send(prepared, timeout=timeout)
            return resp.status_code == 200
        except Exception:
            return False

    def _delete_shard(self, node: str, shard_id: str, timeout: int = 6) -> bool:
        try:
            hdrs = sign_request_headers("DELETE", f"/store/{shard_id}", b"")
            resp = self.http.delete(f"{node}/store/{shard_id}", headers=hdrs, timeout=timeout)
            return resp.status_code in (200, 404)
        except Exception:
            return False

    def _get_shard(self, node: str, shard_id: str, timeout: int = 6):
        try:
            hdrs = sign_request_headers("GET", f"/store/{shard_id}", b"")
            resp = self.http.get(f"{node}/store/{shard_id}", headers=hdrs, timeout=timeout)
            if resp.status_code == 200:
                return resp.content
        except Exception:
            pass
        return None

    # ---------------------------------------------------------------- upload
    def store_upload(self, file_id: str, filename: str, raw_bytes: bytes,
                     actor: str, role: str, ip: str) -> Tuple[dict, dict]:
        """
        Store a file via the v2 chunked pipeline.

        Returns (response_dict, info_dict). Raises ValueError on size cap /
        quorum failure (caller maps to HTTP).

        Concurrency: metadata snapshot + all node network I/O happen outside the
        DB lock; the final chunk/files metadata write is one atomic transaction.
        """
        if self.max_upload_bytes and len(raw_bytes) > self.max_upload_bytes:
            raise ValueError("file_too_large")

        logical_size = len(raw_bytes)
        whole_checksum = hashlib.sha256(raw_bytes).hexdigest()
        k, m = self.k, self.m
        active_kid = KEY_RING.active_kid

        # Phase A: chunk + dedup snapshot (brief read lock).
        chunks = chunker.chunk_bytes(raw_bytes) if self.dedup else [raw_bytes]
        unique: Dict[str, bytes] = {}
        for c in chunks:
            unique.setdefault(chunker.chunk_hash(c), c)

        existing: Dict[str, dict] = {}
        with self._db_lock:
            conn = self._connect()
            try:
                for ch_hash in unique:
                    row = conn.execute(
                        "SELECT kid, nonce, nodes, k, m FROM chunks WHERE chunk_hash=?",
                        (ch_hash,),
                    ).fetchone()
                    if row is not None:
                        existing[ch_hash] = {
                            "kid": row["kid"], "nonce": row["nonce"],
                            "nodes": row["nodes"], "k": row["k"], "m": row["m"],
                        }
            finally:
                conn.close()

        # Phase B: encrypt + shard + quorum upload (no DB lock).
        manifest_chunks: List[dict] = []
        physical_bytes = 0
        dedup_hits = 0
        dedup_saved = 0
        new_chunk_meta: Dict[str, dict] = {}  # ch_hash -> {nonce, nodes, size}

        for ch_hash, ch_bytes in unique.items():
            if ch_hash in existing:
                row = existing[ch_hash]
                dedup_hits += 1
                dedup_saved += len(ch_bytes)
                manifest_chunks.append({
                    "h": ch_hash, "s": len(ch_bytes), "k": row["k"], "m": row["m"],
                })
                continue

            ct, nonce_b64 = encrypt_chunk(active_kid, ch_hash, ch_bytes)
            shards = shard_payload(ct, k=k, m=m)
            stored_nodes: List[str] = [""] * len(shards)
            tried: set = set()
            for idx, shard_b in enumerate(shards):
                node = self._node_for(idx, tried)
                if node is None:
                    break
                tried.add(node)
                sid = _shard_id(ch_hash, active_kid, idx)
                if self._put_shard(node, sid, shard_b, filename):
                    stored_nodes[idx] = node

            stored_count = sum(1 for s in stored_nodes if s)
            if stored_count < k:
                for idx, node in enumerate(stored_nodes):
                    if node:
                        self._delete_shard(node, _shard_id(ch_hash, active_kid, idx))
                raise ValueError(f"quorum_failed:{ch_hash[:12]}")

            new_chunk_meta[ch_hash] = {
                "nonce": nonce_b64,
                "nodes": json.dumps(stored_nodes),
                "size": len(ch_bytes),
            }
            physical_bytes += len(ct)
            manifest_chunks.append({
                "h": ch_hash, "s": len(ch_bytes), "k": k, "m": m,
            })

        # Phase C: single atomic metadata transaction.
        manifest = {
            "v": 2, "k": k, "m": m,
            "chunk_count": len(manifest_chunks),
            "chunks": manifest_chunks,
        }
        shards_info = {
            "engine": "chunked-v2", "k": k, "m": m,
            "chunks": len(manifest_chunks),
            "physical_bytes": physical_bytes,
            "dedup_hits": dedup_hits,
            "dedup_saved_bytes": dedup_saved,
        }

        new_version = 1
        with self._db_lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT MAX(version) AS max_ver FROM files WHERE filename=?",
                    (filename,),
                ).fetchone()
                new_version = (row["max_ver"] or 0) + 1
                conn.execute("UPDATE files SET is_latest=0 WHERE filename=?", (filename,))
                conn.execute(
                    """
                    INSERT INTO files
                        (file_id, filename, version, size, checksum, uploaded_at,
                         nodes, is_latest, nonce, shards_info, manifest, storage_engine)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 1, '', ?, ?, 'chunked-v2')
                    """,
                    (
                        file_id, filename, new_version, logical_size, whole_checksum,
                        _now(), ",".join(self.nodes),
                        json.dumps(shards_info), json.dumps(manifest),
                    ),
                )
                for ch_hash, meta in new_chunk_meta.items():
                    conn.execute(
                        """
                        INSERT INTO chunks
                            (chunk_hash, size, k, m, kid, nonce, nodes, refcount, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                        """,
                        (ch_hash, meta["size"], k, m, active_kid, meta["nonce"],
                         meta["nodes"], _now()),
                    )
                for ch_hash in unique:
                    if ch_hash in existing:
                        conn.execute(
                            "UPDATE chunks SET refcount=refcount+1 WHERE chunk_hash=?",
                            (ch_hash,),
                        )
                conn.commit()
            except ValueError:
                conn.rollback()
                raise
            finally:
                conn.close()

        coordinator_metrics.inc("files_stored_total")
        coordinator_metrics.inc("dedup_chunks_total", len(unique))
        coordinator_metrics.inc("dedup_hits_total", dedup_hits)
        coordinator_metrics.inc("dedup_bytes_saved_total", dedup_saved)

        self.audit.append(actor, role, "upload", filename,
                          f"size={logical_size} chunks={len(manifest_chunks)} "
                          f"dedup_hits={dedup_hits} saved={dedup_saved}", ip)

        resp = {
            "status": "success",
            "file_id": file_id,
            "filename": filename,
            "version": new_version,
            "shards": sum(c["k"] + c["m"] for c in manifest_chunks),
            "encrypted": True,
            "checksum": whole_checksum,
            "engine": "chunked-v2",
            "chunks": len(manifest_chunks),
            "dedup_hits": dedup_hits,
            "dedup_saved_bytes": dedup_saved,
            "physical_bytes": physical_bytes,
        }
        info = {
            "engine": "chunked-v2", "k": k, "m": m,
            "logical_bytes": logical_size, "physical_bytes": physical_bytes,
            "dedup_hits": dedup_hits, "dedup_saved_bytes": dedup_saved,
            "unique_chunks": len(unique),
        }
        return resp, info

    # ---------------------------------------------------------------- read
    def _chunk_row(self, ch_hash: str) -> Optional[sqlite3.Row]:
        with self._db_lock:
            conn = self._connect()
            try:
                return conn.execute(
                    "SELECT * FROM chunks WHERE chunk_hash=?", (ch_hash,)
                ).fetchone()
            finally:
                conn.close()

    def read_file(self, row: sqlite3.Row, actor: str, role: str, ip: str) -> bytes:
        """
        Reconstruct a file's plaintext. Handles chunked-v2 and legacy rows.
        Raises ValueError if a chunk cannot be reconstructed (-> 503).
        """
        storage_engine = row["storage_engine"] or "legacy"
        manifest_raw = row["manifest"] or ""
        checksum = row["checksum"]

        if storage_engine == "chunked-v2" and manifest_raw:
            manifest = json.loads(manifest_raw)
            k = manifest.get("k", self.k)
            m = manifest.get("m", self.m)
            chunks_meta = manifest.get("chunks", [])
            out = bytearray()
            for ch in chunks_meta:
                ch_hash = ch["h"]
                crow = self._chunk_row(ch_hash)
                if crow is None:
                    raise ValueError(f"missing_chunk:{ch_hash[:12]}")
                ck = crow["kid"]
                nonce_b64 = crow["nonce"]
                nodes_list = json.loads(crow["nodes"] or "[]")
                shards_buf = [None] * (k + m)
                for idx, node in enumerate(nodes_list):
                    if not node:
                        continue
                    data = None
                    for cand in self._candidate_nodes(idx, {node}):
                        sid = _shard_id(ch_hash, ck, idx)
                        data = self._get_shard(cand, sid)
                        if data is not None:
                            break
                    if data is None:
                        for cand in self.nodes:
                            if cand in {n for n in nodes_list if n}:
                                continue
                            sid = _shard_id(ch_hash, ck, idx)
                            data = self._get_shard(cand, sid)
                            if data is not None:
                                break
                    shards_buf[idx] = data

                available = [s for s in shards_buf if s is not None]
                if len(available) < k:
                    raise ValueError(f"insufficient_shards:{ch_hash[:12]}")
                ct = reconstruct_payload(shards_buf, k=k, m=m)
                pt = decrypt_chunk(ck, ch_hash, ct, nonce_b64)
                if hashlib.sha256(pt).hexdigest() != ch_hash:
                    raise ValueError(f"chunk_hash_mismatch:{ch_hash[:12]}")
                out.extend(pt[: ch["s"]])

            plaintext = bytes(out)
            if hashlib.sha256(plaintext).hexdigest() != checksum:
                raise ValueError("file_checksum_mismatch")
            self.audit.append(actor, role, "download", row["filename"], "ok", ip)
            coordinator_metrics.inc("files_downloaded_total")
            return plaintext

        # ---------------- legacy v1 path ----------------
        shards_metadata = json.loads(row["shards_info"]) if row["shards_info"] else {
            "k": self.k, "m": self.m, "shard_count": self.k + self.m
        }
        k_val = shards_metadata.get("k", self.k)
        m_val = shards_metadata.get("m", self.m)
        shard_count = shards_metadata.get("shard_count", k_val + m_val)

        shards_buf = [None] * shard_count
        for idx in range(shard_count):
            target_node = self.nodes[idx % len(self.nodes)] if self.nodes else None
            if not target_node:
                continue
            shard_id = f"{row['file_id']}_shard_{idx}"
            data = None
            for cand in self._candidate_nodes(idx, {target_node}):
                data = self._get_shard(cand, shard_id)
                if data is not None:
                    break
            if data is None:
                data = self._get_shard(target_node, shard_id)
            shards_buf[idx] = data

        encrypted_payload = reconstruct_payload(shards_buf, k=k_val, m=m_val)
        nonce_bytes = base64.b64decode(row["nonce"]) if row["nonce"] else b""
        decrypted_payload = decrypt_payload(encrypted_payload, nonce_bytes)
        if hashlib.sha256(decrypted_payload).hexdigest() != checksum:
            raise ValueError("file_checksum_mismatch")
        self.audit.append(actor, role, "download_legacy", row["filename"], "ok", ip)
        coordinator_metrics.inc("files_downloaded_total")
        return decrypted_payload

    # ---------------------------------------------------------------- release/delete
    def release_manifest(self, manifest: dict) -> int:
        """Decrement refcounts for chunks in a manifest. Returns chunks freed."""
        if not manifest:
            return 0
        freed = 0
        with self._db_lock:
            conn = self._connect()
            try:
                for ch in manifest.get("chunks", []):
                    ch_hash = ch["h"]
                    row = conn.execute(
                        "SELECT refcount, nodes, kid FROM chunks WHERE chunk_hash=?",
                        (ch_hash,),
                    ).fetchone()
                    if row is None:
                        continue
                    new_rc = int(row["refcount"]) - 1
                    if new_rc <= 0:
                        conn.execute("DELETE FROM chunks WHERE chunk_hash=?", (ch_hash,))
                        freed += 1
                        nodes_list = json.loads(row["nodes"] or "[]")
                        for idx, node in enumerate(nodes_list):
                            if node:
                                self._delete_shard(
                                    node, _shard_id(ch_hash, row["kid"], idx)
                                )
                    else:
                        conn.execute(
                            "UPDATE chunks SET refcount=? WHERE chunk_hash=?",
                            (new_rc, ch_hash),
                        )
                conn.commit()
            finally:
                conn.close()
        return freed

    def delete_file(self, row: sqlite3.Row, actor: str, role: str, ip: str) -> dict:
        """
        Delete a file version. Decrements chunk refcounts, GCs zero-ref chunks,
        promotes the next version to latest if this was latest.
        """
        filename = row["filename"]
        is_latest = bool(row["is_latest"])
        file_id = row["file_id"]
        storage_engine = row["storage_engine"] or "legacy"
        manifest_raw = row["manifest"] or ""

        freed_chunks = 0
        if storage_engine == "chunked-v2" and manifest_raw:
            manifest = json.loads(manifest_raw)
            freed_chunks = self.release_manifest(manifest)

        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM files WHERE file_id=?", (file_id,))
                if storage_engine == "legacy":
                    shards_metadata = json.loads(row["shards_info"]) if row["shards_info"] else {}
                    shard_count = shards_metadata.get("shard_count", self.k + self.m)
                    for idx in range(shard_count):
                        shard_id = f"{file_id}_shard_{idx}"
                        for node in self.nodes:
                            self._delete_shard(node, shard_id)
                conn.commit()

                promoted = None
                if is_latest:
                    nxt = conn.execute(
                        "SELECT file_id, version FROM files WHERE filename=? "
                        "ORDER BY version DESC LIMIT 1",
                        (filename,),
                    ).fetchone()
                    if nxt:
                        conn.execute(
                            "UPDATE files SET is_latest=1 WHERE file_id=?",
                            (nxt["file_id"],),
                        )
                        conn.commit()
                        promoted = nxt["version"]
            finally:
                conn.close()

        self.audit.append(actor, role, "delete", filename,
                          f"freed_chunks={freed_chunks} promoted={promoted}", ip)
        coordinator_metrics.inc("files_deleted_total")
        return {
            "status": "deleted", "file_id": file_id,
            "freed_chunks": freed_chunks, "promoted_version": promoted,
        }

    # ---------------------------------------------------------------- recovery
    def repair_chunk_for_node(self, node_url: str) -> int:
        """Ensure node_url holds shards for assigned chunks + fill under-replicated slots."""
        repaired = 0
        with self._db_lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM chunks").fetchall()
            finally:
                conn.close()

        for crow in rows:
            ch_hash = crow["chunk_hash"]
            k = crow["k"]; m = crow["m"]
            ck = crow["kid"]; nonce_b64 = crow["nonce"]
            nodes_list = json.loads(crow["nodes"] or "[]")
            changed = False

            # 1) verify assigned shards exist on node_url; repair missing ones.
            for idx in range(k + m):
                if idx >= len(nodes_list) or nodes_list[idx] != node_url:
                    continue
                sid = _shard_id(ch_hash, ck, idx)
                if self._get_shard(node_url, sid) is None:
                    shards_buf = [None] * (k + m)
                    ok_src = True
                    for j in range(k + m):
                        if j == idx:
                            continue
                        nj = nodes_list[j] if j < len(nodes_list) else ""
                        if not nj:
                            ok_src = False; break
                        data = self._get_shard(nj, _shard_id(ch_hash, ck, j))
                        if data is None:
                            ok_src = False; break
                        shards_buf[j] = data
                    if not ok_src or sum(1 for s in shards_buf if s is not None) < k:
                        continue
                    ct = reconstruct_payload(shards_buf, k=k, m=m)
                    shards = shard_payload(ct, k=k, m=m)
                    if self._put_shard(node_url, sid, shards[idx], "recovery"):
                        nodes_list[idx] = node_url
                        changed = True
                        repaired += 1
                        coordinator_metrics.inc("self_healing_repairs_total")

            # 2) fill empty slots with node_url up to full replication (k+m).
            while sum(1 for n in nodes_list if n) < (k + m) and node_url not in nodes_list:
                empty_idx = next((i for i, n in enumerate(nodes_list) if not n), None)
                if empty_idx is None:
                    break
                shards_buf = [None] * (k + m)
                have = 0
                for j in range(k + m):
                    nj = nodes_list[j] if j < len(nodes_list) else ""
                    if not nj:
                        continue
                    data = self._get_shard(nj, _shard_id(ch_hash, ck, j))
                    if data is not None:
                        shards_buf[j] = data
                        have += 1
                if have < k:
                    break
                ct = reconstruct_payload(shards_buf, k=k, m=m)
                shards = shard_payload(ct, k=k, m=m)
                sid = _shard_id(ch_hash, ck, empty_idx)
                if self._put_shard(node_url, sid, shards[empty_idx], "recovery"):
                    nodes_list[empty_idx] = node_url
                    changed = True
                    repaired += 1
                    coordinator_metrics.inc("self_healing_repairs_total")

            if changed:
                with self._db_lock:
                    conn = self._connect()
                    try:
                        conn.execute(
                            "UPDATE chunks SET nodes=? WHERE chunk_hash=?",
                            (json.dumps(nodes_list), ch_hash),
                        )
                        conn.commit()
                    finally:
                        conn.close()
        return repaired

    def repair_legacy_for_node(self, node_url: str) -> int:
        """Legacy v1 single-blob shard repair for a recovering node."""
        repaired = 0
        node_idx = self.nodes.index(node_url) if node_url in self.nodes else 0
        with self._db_lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM files WHERE storage_engine='legacy' OR manifest=''"
                ).fetchall()
            finally:
                conn.close()

        for row in rows:
            shard_id = f"{row['file_id']}_shard_{node_idx}"
            if self._get_shard(node_url, shard_id) is not None:
                continue
            shards_metadata = json.loads(row["shards_info"]) if row["shards_info"] else {}
            k = shards_metadata.get("k", self.k)
            m = shards_metadata.get("m", self.m)
            shard_count = shards_metadata.get("shard_count", k + m)
            shards_buf = [None] * shard_count
            have = 0
            for j in range(shard_count):
                peer = self.nodes[j % len(self.nodes)] if self.nodes else None
                if peer == node_url or not peer:
                    continue
                data = self._get_shard(peer, f"{row['file_id']}_shard_{j}")
                if data is not None:
                    shards_buf[j] = data
                    have += 1
            if have < k:
                continue
            try:
                ct = reconstruct_payload(shards_buf, k=k, m=m)
            except Exception:
                continue
            shards = shard_payload(ct, k=k, m=m)
            if self._put_shard(node_url, shard_id, shards[node_idx], "recovery"):
                new_nodes = ",".join(
                    sorted(set((row["nodes"] or "").split(",")) | {node_url})
                )
                with self._db_lock:
                    conn = self._connect()
                    try:
                        conn.execute(
                            "UPDATE files SET nodes=? WHERE file_id=?",
                            (new_nodes, row["file_id"]),
                        )
                        conn.commit()
                    finally:
                        conn.close()
                repaired += 1
                coordinator_metrics.inc("self_healing_repairs_total")
        return repaired

    # ---------------------------------------------------------------- rekey
    def rekey_chunks(self, from_kid: str, to_kid: str, actor: str, ip: str) -> dict:
        """Re-encrypt every chunk under `from_kid` to `to_kid` (shard ids embed kid)."""
        rotated = 0
        failed: List[str] = []
        with self._db_lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM chunks WHERE kid=?", (from_kid,)).fetchall()
            finally:
                conn.close()

        for crow in rows:
            ch_hash = crow["chunk_hash"]
            try:
                k = crow["k"]; m = crow["m"]
                nodes_list = json.loads(crow["nodes"] or "[]")
                shards_buf = [None] * (k + m)
                have = 0
                for j in range(k + m):
                    nj = nodes_list[j] if j < len(nodes_list) else ""
                    if not nj:
                        continue
                    sid = _shard_id(ch_hash, from_kid, j)
                    data = self._get_shard(nj, sid)
                    if data is not None:
                        shards_buf[j] = data
                        have += 1
                if have < k:
                    failed.append(ch_hash); continue
                ct = reconstruct_payload(shards_buf, k=k, m=m)
                old_nonce = crow["nonce"]
                pt = decrypt_chunk(from_kid, ch_hash, ct, old_nonce)
                if hashlib.sha256(pt).hexdigest() != ch_hash:
                    failed.append(ch_hash); continue

                new_ct, new_nonce = encrypt_chunk(to_kid, ch_hash, pt)
                new_shards = shard_payload(new_ct, k=k, m=m)
                new_nodes: List[str] = [""] * (k + m)
                for idx, shard_b in enumerate(new_shards):
                    node = self._node_for(idx, set())
                    if not node:
                        break
                    sid = _shard_id(ch_hash, to_kid, idx)
                    if self._put_shard(node, sid, shard_b, "rekey"):
                        new_nodes[idx] = node
                if sum(1 for s in new_nodes if s) < k:
                    for idx, node in enumerate(new_nodes):
                        if node:
                            self._delete_shard(node, _shard_id(ch_hash, to_kid, idx))
                    failed.append(ch_hash); continue

                with self._db_lock:
                    conn = self._connect()
                    try:
                        conn.execute(
                            "UPDATE chunks SET kid=?, nonce=?, nodes=? WHERE chunk_hash=?",
                            (to_kid, new_nonce, json.dumps(new_nodes), ch_hash),
                        )
                        conn.commit()
                    finally:
                        conn.close()

                for j in range(k + m):
                    nj = nodes_list[j] if j < len(nodes_list) else ""
                    if nj:
                        self._delete_shard(nj, _shard_id(ch_hash, from_kid, j))
                rotated += 1
                coordinator_metrics.inc("key_rotations_total")
            except Exception:
                failed.append(ch_hash)

        self.audit.append(actor, "Admin", "rekey", "chunks",
                          f"from={from_kid} to={to_kid} rotated={rotated} failed={len(failed)}", ip)
        return {"rotated": rotated, "failed": failed}

    # ---------------------------------------------------------------- stats
    def stats(self) -> dict:
        with self._db_lock:
            conn = self._connect()
            try:
                files_latest = conn.execute(
                    "SELECT COUNT(*) AS c FROM files WHERE is_latest=1"
                ).fetchone()["c"]
                versions = conn.execute("SELECT COUNT(*) AS c FROM files").fetchone()["c"]
                logical = conn.execute(
                    "SELECT SUM(size) AS s FROM files WHERE is_latest=1"
                ).fetchone()["s"] or 0
                unique_chunks = conn.execute("SELECT COUNT(*) AS c FROM chunks").fetchone()["c"]
                physical = conn.execute("SELECT SUM(size) AS s FROM chunks").fetchone()["s"] or 0
                dedup_saved = conn.execute(
                    "SELECT SUM((refcount - 1) * size) AS s FROM chunks"
                ).fetchone()["s"] or 0
                audit_entries = conn.execute("SELECT COUNT(*) AS c FROM audit_log").fetchone()["c"]
                engine_rows = conn.execute(
                    "SELECT storage_engine, COUNT(*) AS c FROM files GROUP BY storage_engine"
                ).fetchall()
                kid_rows = conn.execute(
                    "SELECT kid, COUNT(*) AS c FROM chunks GROUP BY kid"
                ).fetchall()
            finally:
                conn.close()

        dedup_ratio = (physical / logical) if logical else 1.0
        return {
            "files_latest": files_latest,
            "versions": versions,
            "logical_bytes": logical,
            "physical_bytes": physical,
            "unique_chunks": unique_chunks,
            "dedup_ratio": round(dedup_ratio, 4),
            "dedup_saved_bytes": int(dedup_saved),
            "audit_entries": audit_entries,
            "engine_breakdown": {r["storage_engine"]: r["c"] for r in engine_rows},
            "chunks_by_kid": {r["kid"]: r["c"] for r in kid_rows},
            "nodes": self.nodes,
        }
