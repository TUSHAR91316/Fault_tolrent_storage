"""
Request signing verification for storage nodes — FaultTolerant Storage v2.

The coordinator signs every shard operation (store/get/delete/checkpoint) with
HMAC-SHA256. Nodes verify the signature, reject replayed nonces, and bound
timestamp skew. When FTS_CLUSTER_SECRET is unset, nodes run in demo mode
(accept unsigned requests) for backward compatibility.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import threading
import time
from typing import Callable, Dict, Optional

from flask import request, jsonify


def _cluster_secret() -> Optional[bytes]:
    s = os.environ.get("FTS_CLUSTER_SECRET", "").strip()
    return s.encode("utf-8") if s else None


_SKEW_SECONDS = int(os.environ.get("FTS_AUTH_SKEW", "300"))
_NONCE_TTL = int(os.environ.get("FTS_AUTH_NONCE_TTL", "600"))
_MAX_NONCES = int(os.environ.get("FTS_AUTH_MAX_NONCES", "4096"))


# Signing-exempt paths (health/metrics must stay reachable unsigned).
EXEMPT_PATHS = ("/health", "/metrics")


class ReplayCache:
    """Bounded, TTL-pruned nonce cache to defeat replay attacks."""

    def __init__(self, max_entries: int = _MAX_NONCES, ttl: int = _NONCE_TTL) -> None:
        self.max_entries = max_entries
        self.ttl = ttl
        self._store: Dict[str, float] = {}
        self._lock = threading.Lock()

    def check_and_record(self, nonce: str, now: Optional[float] = None) -> bool:
        """Return True if nonce is fresh (accepted and recorded), False if replay/expired."""
        if now is None:
            now = time.time()
        with self._lock:
            cutoff = now - self.ttl
            # prune expired
            if len(self._store) > self.max_entries // 2:
                for k in list(self._store):
                    if self._store[k] < cutoff:
                        del self._store[k]
            if nonce in self._store:
                return False
            # enforce hard cap by evicting oldest
            if len(self._store) >= self.max_entries:
                oldest = min(self._store, key=self._store.get)
                del self._store[oldest]
            self._store[nonce] = now
            return True


replay_cache = ReplayCache()


def verify_signed_request(now: Optional[float] = None) -> Optional[tuple]:
    """
    Verify an inbound signed request. Returns a Flask (response, status_code)
    tuple on failure, or None when the request is valid / signing is disabled /
    path is exempt.

    Expected headers:
        X-FTS-Timestamp: unix seconds
        X-FTS-Nonce:     random hex
        X-FTS-Signature: hex HMAC-SHA256(secret, canonical + "\n" + nonce)
    Canonical: "{METHOD}\n{path}\n{timestamp}\n{sha256_hex(body)}"
    """
    secret = _cluster_secret()
    if secret is None:
        return None  # demo mode — signing not configured
    if request.path in EXEMPT_PATHS or request.path.startswith("/health") or request.path.startswith("/metrics"):
        return None

    if now is None:
        now = time.time()

    ts_header = request.headers.get("X-FTS-Timestamp")
    nonce_header = request.headers.get("X-FTS-Nonce")
    sig_header = request.headers.get("X-FTS-Signature")
    if not (ts_header and nonce_header and sig_header):
        return jsonify({"error": "Missing signing headers."}), 401

    try:
        ts = int(ts_header)
    except ValueError:
        return jsonify({"error": "Invalid timestamp."}), 401
    if abs(now - ts) > int(os.environ.get("FTS_AUTH_SKEW", str(_SKEW_SECONDS))):
        return jsonify({"error": "Timestamp skew exceeded."}), 401

    if not replay_cache.check_and_record(nonce_header, now):
        return jsonify({"error": "Replay nonce detected."}), 401

    # Hash the body exactly as received.
    body = request.get_data(cache=True)
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"{request.method.upper()}\n{request.path}\n{ts}\n{body_hash}"
    expected = hmac.new(
        secret, (canonical + "\n" + nonce_header).encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, sig_header):
        return jsonify({"error": "Signature mismatch."}), 401
    return None


def require_signature(view_func: Callable) -> Callable:
    """Decorator for node routes that must be signed."""

    from functools import wraps

    @wraps(view_func)
    def wrapper(*args, **kwargs):
        result = verify_signed_request()
        if result is not None:
            return result
        return view_func(*args, **kwargs)
    return wrapper
