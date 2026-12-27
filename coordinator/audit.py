"""
Tamper-evident audit log — FaultVault v2.

Append-only, hash-chained log stored in SQLite so every security-relevant action
can be verified for integrity (detects insertion, deletion, modification, reorder).

Chain rule:
    entry_hash = SHA-256(prev_hash || "|" || ts || "|" || actor || "|" || role
                         || "|" || action || "|" || resource || "|" || detail || "|" || ip)
    genesis prev_hash = "0"*64
"""
from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
from typing import Dict, List, Optional

GENESIS_PREV_HASH = "0" * 64


def _entry_hash(prev_hash: str, ts: str, actor: str, role: str, action: str,
                resource: str, detail: str, ip: str) -> str:
    payload = "|".join([prev_hash, ts, actor, role, action, resource, detail, ip])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLog:
    """
    Thread-safe append-only audit log.

    One `AuditLog` per SQLite DB (the coordinator metadata DB). All writes are
    serialized by an in-process lock; the DB itself is the source of truth.
    """

    def __init__(self, db_path: str, lock: Optional[threading.Lock] = None) -> None:
        self.db_path = db_path
        self._lock = lock or threading.Lock()
        self._conn = self._connect()
        self._ensure_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _ensure_schema(self) -> None:
        with self._lock:
            self._conn.execute(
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
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor);"
            )
            self._conn.commit()

    def _head(self) -> tuple:
        """Return (last_seq, last_entry_hash) or (0, GENESIS_PREV_HASH)."""
        row = self._conn.execute(
            "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return 0, GENESIS_PREV_HASH
        return int(row["seq"]), row["entry_hash"]

    def append(self, actor: str, role: str, action: str,
               resource: str = "", detail: str = "", ip: str = "") -> Dict:
        """Append an entry; returns the inserted row dict."""
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self._lock:
            prev_seq, prev_hash = self._head()
            entry_hash = _entry_hash(prev_hash, ts, actor, role, action,
                                     resource, detail, ip)
            cur = self._conn.execute(
                """
                INSERT INTO audit_log
                    (ts, actor, role, action, resource, detail, ip, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, actor, role, action, resource, detail, ip,
                 prev_hash, entry_hash),
            )
            self._conn.commit()
            seq = int(cur.lastrowid)
        return {
            "seq": seq, "ts": ts, "actor": actor, "role": role, "action": action,
            "resource": resource, "detail": detail, "ip": ip,
            "prev_hash": prev_hash, "entry_hash": entry_hash,
        }

    def recent(self, limit: int = 50, offset: int = 0) -> List[Dict]:
        """Newest-first page of entries."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY seq DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            count = self._conn.execute("SELECT COUNT(*) AS c FROM audit_log").fetchone()["c"]
        return ([dict(r) for r in rows], int(count))

    def verify(self) -> Dict:
        """
        Recompute the chain and report validity.
        Detects: modified detail/actor/etc., deleted middle rows (prev_hash break),
                 reordered rows, truncated head (head hash still verifies but count
                 may be lower — callers should track expected count separately).
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY seq ASC"
            ).fetchall()
            count = len(rows)

        prev_hash = GENESIS_PREV_HASH
        broken_at = None
        for idx, row in enumerate(rows):
            expected = _entry_hash(prev_hash, row["ts"], row["actor"], row["role"],
                                   row["action"], row["resource"], row["detail"], row["ip"])
            if expected != row["entry_hash"] or row["prev_hash"] != prev_hash:
                broken_at = int(row["seq"])
                break
            prev_hash = row["entry_hash"]

        return {
            "valid": broken_at is None,
            "entries": count,
            "broken_at": broken_at,
            "head_hash": prev_hash if count else GENESIS_PREV_HASH,
        }

    def head_hash(self) -> str:
        """Current chain head (for external anchoring / monitoring)."""
        with self._lock:
            _, h = self._head()
        return h
