"""
Next-Gen unit tests — FaultTolerant Storage v2.

Covers: content-defined chunking, vectorized Reed-Solomon, key ring + chunk AEAD,
hashed API keys + strict auth, HMAC signing, tamper-evident audit chain,
multi-signal threat engine, drift detector, model registry.

Run:  python -m pytest tests/test_nextgen_unit.py -q
"""
import hashlib
import hmac
import json
import math
import os
import sys
import tempfile
import time

import pytest

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT)

# ── coordinator modules (dual-mode import) ───────────────────────────────────
try:
    from coordinator import chunker
    from coordinator.security_ec import (
        KEY_RING, encrypt_chunk, decrypt_chunk, shard_payload, reconstruct_payload,
        authenticate_api_key, check_permission, sign_request_headers,
        verify_request_signature, MASTER_KEY_32,
    )
    from coordinator.audit import AuditLog, GENESIS_PREV_HASH
except ImportError:
    sys.path.insert(0, os.path.join(PROJECT, "coordinator"))
    import chunker  # type: ignore
    from security_ec import (  # type: ignore
        KEY_RING, encrypt_chunk, decrypt_chunk, shard_payload, reconstruct_payload,
        authenticate_api_key, check_permission, sign_request_headers,
        verify_request_signature, MASTER_KEY_32,
    )
    from audit import AuditLog, GENESIS_PREV_HASH  # type: ignore

# ── ai modules ───────────────────────────────────────────────────────────────
try:
    from ai.threat_engine import analyze as threat_analyze
    from ai.mlops import ModelRegistry, DriftDetector
    from ai.models import failure_predictor, access_anomaly_detector
except ImportError:
    sys.path.insert(0, os.path.join(PROJECT, "ai"))
    from threat_engine import analyze as threat_analyze  # type: ignore
    from mlops import ModelRegistry, DriftDetector  # type: ignore
    from models import failure_predictor, access_anomaly_detector  # type: ignore


# ─────────────────────────────────────────────────────────────────────────────
# Chunker
# ─────────────────────────────────────────────────────────────────────────────
def test_chunker_deterministic_and_reassemble():
    data = os.urandom(250000)
    chunks = chunker.chunk_bytes(data)
    assert b"".join(chunks) == data
    for c in chunks:
        assert chunker.CHUNK_MIN <= len(c) <= chunker.CHUNK_MAX


def test_chunker_tiny_file_single_chunk():
    assert chunker.chunk_bytes(b"hi") == [b"hi"]
    assert chunker.chunk_bytes(b"") == []


def test_chunker_shift_resistance():
    base = os.urandom(300000)
    c1 = chunker.chunk_bytes(base)
    c2 = chunker.chunk_bytes(os.urandom(100) + base)
    s1 = {chunker.chunk_hash(c) for c in c1}
    s2 = {chunker.chunk_hash(c) for c in c2}
    shared = len(s1 & s2)
    assert shared / len(s1) >= 0.6, f"too little shift-resistance: {shared}/{len(s1)}"


# ─────────────────────────────────────────────────────────────────────────────
# Vectorized Reed-Solomon (byte-identical shard format; full erasure coverage)
# ─────────────────────────────────────────────────────────────────────────────
import itertools  # noqa: E402

@pytest.mark.parametrize("k,m", [(2, 1), (3, 1), (3, 2), (4, 2), (2, 2), (6, 3)])
def test_rs_full_and_single_erasure(k, m):
    data = os.urandom(900)
    shards = shard_payload(data, k=k, m=m)
    assert len(shards) == k + m
    assert reconstruct_payload(list(shards), k=k, m=m) == data
    for i in range(k + m):
        buf = list(shards)
        buf[i] = None
        assert reconstruct_payload(buf, k=k, m=m) == data


@pytest.mark.parametrize("k,m", [(3, 2), (4, 2), (6, 3)])
def test_rs_double_erasure(k, m):
    data = os.urandom(500)
    shards = shard_payload(data, k=k, m=m)
    for miss in itertools.combinations(range(k + m), 2):
        buf = list(shards)
        for x in miss:
            buf[x] = None
        assert reconstruct_payload(buf, k=k, m=m) == data


def test_rs_insufficient_shards_rejected():
    shards = shard_payload(b"hello world", k=2, m=1)
    with pytest.raises(ValueError):
        reconstruct_payload([None, None, shards[2]], k=2, m=1)


def test_rs_perf_smoke():
    data = os.urandom(65536)
    shards = shard_payload(data, 2, 1)
    t = time.time()
    reconstruct_payload([None, shards[1], shards[2]], 2, 1)
    assert time.time() - t < 1.0


# ─────────────────────────────────────────────────────────────────────────────
# Key ring + chunk AEAD
# ─────────────────────────────────────────────────────────────────────────────
def test_key_ring_default_is_v1_master():
    assert KEY_RING.active_kid == "k1"
    assert KEY_RING.get("k1") == MASTER_KEY_32


def test_key_ring_env_parse():
    KEY_RING._keys.clear()
    KEY_RING._active = None
    os.environ["FTS_KEY_RING"] = "k2:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef;k3:my-pass"
    os.environ["FTS_ACTIVE_KID"] = "k3"
    KEY_RING._load_env()
    assert KEY_RING.active_kid == "k3"
    assert KEY_RING.get("k2") == bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    assert KEY_RING.get("k3") == hashlib.sha256(b"my-pass").digest()
    del os.environ["FTS_KEY_RING"]; del os.environ["FTS_ACTIVE_KID"]


def test_chunk_aead_roundtrip_and_binding():
    KEY_RING.add("k9", "rotate-me")
    ch = hashlib.sha256(b"the-chunk").hexdigest()
    ct, nonce = encrypt_chunk("k9", ch, b"the-chunk")
    assert decrypt_chunk("k9", ch, ct, nonce) == b"the-chunk"
    # wrong kid rejected
    with pytest.raises(Exception):
        decrypt_chunk("k8", ch, ct, nonce)
    # tampered content hash (AAD) rejected
    with pytest.raises(Exception):
        decrypt_chunk("k9", hashlib.sha256(b"other").hexdigest(), ct, nonce)


# ─────────────────────────────────────────────────────────────────────────────
# Hashed API keys + strict auth + RBAC
# ─────────────────────────────────────────────────────────────────────────────
def test_api_key_defaults_and_strict():
    # non-strict (default): missing -> Admin
    assert authenticate_api_key(None) == (True, "Admin", "")
    assert authenticate_api_key("admin-secret-key-99") == (True, "Admin", "")
    assert authenticate_api_key("reader-secret-key-11") == (True, "Reader", "")
    assert not authenticate_api_key("nope")[0]
    assert check_permission("Admin", "delete") and not check_permission("Reader", "write")
    assert check_permission("Auditor", "audit") and not check_permission("Auditor", "write")

    # registry never holds plaintext
    for kh in KEY_RING.__class__ and []:  # noop placeholder
        pass
    import coordinator.security_ec as sec
    reg_keys = set()
    with sec.API_KEY_REGISTRY_LOCK:
        reg_keys = set(sec.API_KEY_REGISTRY.keys())
    for kh in reg_keys:
        assert kh not in ("admin-secret-key-99", "writer-secret-key-55", "reader-secret-key-11")

    # strict mode
    os.environ["FTS_STRICT_AUTH"] = "1"
    sec._load_api_keys()
    assert authenticate_api_key(None) == (False, "", "API key required.")
    assert authenticate_api_key("admin-secret-key-99")[0] is True
    del os.environ["FTS_STRICT_AUTH"]
    sec._load_api_keys()


# ─────────────────────────────────────────────────────────────────────────────
# HMAC signing
# ─────────────────────────────────────────────────────────────────────────────
def test_signing_roundtrip_and_tamper():
    os.environ["FTS_CLUSTER_SECRET"] = "unit-test-secret"
    hdrs = sign_request_headers("POST", "/store/x", b"body")
    ok, err = verify_request_signature("POST", "/store/x", b"body", hdrs)
    assert ok is True and err == ""
    # tampered body
    ok2, _ = verify_request_signature("POST", "/store/x", b"tampered", hdrs)
    assert ok2 is False
    # skew
    import time as _time
    ok3, err3 = verify_request_signature("POST", "/store/x", b"body", hdrs, now=_time.time() + 400)
    assert ok3 is False and "skew" in err3
    # replay nonce
    seen = {}
    hdrs2 = sign_request_headers("GET", "/store/y", b"")
    verify_request_signature("GET", "/store/y", b"", hdrs2, seen_nonces=seen)
    ok4, _ = verify_request_signature("GET", "/store/y", b"", hdrs2, seen_nonces=seen)
    assert ok4 is False
    del os.environ["FTS_CLUSTER_SECRET"]


# ─────────────────────────────────────────────────────────────────────────────
# Audit chain
# ─────────────────────────────────────────────────────────────────────────────
def test_audit_chain_tamper_detection():
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "audit.db")
    import sqlite3
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE files (file_id TEXT PRIMARY KEY, filename TEXT)")
    c.commit(); c.close()
    lock = __import__("threading").Lock()
    al = AuditLog(db, lock)
    al.append("admin", "Admin", "upload", "f1", "ok", "1.2.3.4")
    al.append("writer", "Writer", "download", "f1", "ok", "1.2.3.4")
    v = al.verify()
    assert v["valid"] is True and v["entries"] == 2
    # tamper a middle row
    al._conn.execute("UPDATE audit_log SET detail='tampered' WHERE seq=1")
    al._conn.commit()
    v2 = al.verify()
    assert v2["valid"] is False and v2["broken_at"] == 1


# ─────────────────────────────────────────────────────────────────────────────
# Threat engine
# ─────────────────────────────────────────────────────────────────────────────
def test_threat_clean_and_rules():
    r = threat_analyze("def add(a, b): return a + b")
    assert r["malicious"] is False and r["risk_score"] < 0.6
    r = threat_analyze("'; drop table users; --")
    assert r["malicious"] is True and r["reasons"]
    r = threat_analyze("<script>alert(1)</script>")
    assert r["malicious"] is True
    r = threat_analyze("your files have been encrypted pay bitcoin")
    assert r["malicious"] is True


def test_threat_base64_and_magic():
    import base64
    b64 = base64.b64encode(b"; drop table users; --").decode()
    r = threat_analyze("x " + b64)
    assert r["malicious"] is True
    r = threat_analyze("plain", content_bytes=b"\x7fELF")
    assert r["malicious"] is True


# ─────────────────────────────────────────────────────────────────────────────
# Drift detector
# ─────────────────────────────────────────────────────────────────────────────
def test_drift_normal_vs_shifted():
    base = {"cpu": {"mean": 30.0, "std": 10.0}, "ram": {"mean": 50.0, "std": 15.0}}
    dd = DriftDetector(base, threshold=1.0)
    assert dd.evaluate({"cpu": [30, 32], "ram": [50, 52]})["drifted"] is False
    r = dd.evaluate({"cpu": [80, 85, 90], "ram": [50, 52]})
    assert r["drifted"] is True and r["top_feature"] == "cpu"


# ─────────────────────────────────────────────────────────────────────────────
# Model registry
# ─────────────────────────────────────────────────────────────────────────────
def test_model_registry_save_load_corrupt():
    tmp = tempfile.mkdtemp()
    reg = ModelRegistry(tmp)
    m = reg.save("x", {"a": 1}, {"records_used": 3})
    p, meta = reg.load_latest("x")
    assert p == {"a": 1} and meta.version == m.version
    # corrupt
    art = os.path.join(tmp, "x", m.version + ".joblib")
    with open(art, "ab") as f:
        f.write(b"zzz")
    p2, _ = reg.load_latest("x")
    assert p2 is None
    assert len(reg.list("x")) == 1


# ─────────────────────────────────────────────────────────────────────────────
# Bounded access detector threshold semantics
# ─────────────────────────────────────────────────────────────────────────────
def test_access_detector_bounded_and_threshold():
    d = access_anomaly_detector
    for i in range(15):
        assert d.record_access_and_check("1.2.3.4") is False
    assert d.record_access_and_check("1.2.3.4") is True
    # IP cap: fresh instance with MAX_IPS=3
    import ai.models as am
    cap = am.AccessAnomalyDetector()
    cap.MAX_IPS = 3
    for ip in ("1.1.1.1", "2.2.2.2", "3.3.3.3"):
        cap.record_access_and_check(ip)
    assert len(cap.history) == 3
    cap.record_access_and_check("4.4.4.4")  # should evict one
    assert len(cap.history) <= 3
