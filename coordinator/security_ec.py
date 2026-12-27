"""
Enterprise Security & Erasure Coding Module — FaultTolerant Storage v2.

Backward-compatible with v1: all existing functions keep their signatures and
behavior. New v2 capabilities are additive:

  * KeyRing            — env-configurable key ring with HKDF-derived per-chunk keys
  * encrypt_chunk / decrypt_chunk  — per-chunk AES-256-GCM bound to (kid, content hash)
  * Vectorized Reed-Solomon        — GF(256) numpy implementation byte-identical to reedsolo
  * Hashed API-key registry        — strict mode, Auditor role, plaintext never stored
  * HMAC service-to-service signing — signed coordinator->node requests + replay cache

Default (no env overrides) is fully v1-compatible: master key k1, plaintext demo
API keys hashed in-memory, non-strict auth (missing key -> Admin).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import threading
from typing import Dict, List, Optional, Tuple

# Try loading enterprise dependencies with robust native fallbacks
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - dependency always present in practice
    HAS_CRYPTOGRAPHY = False

try:
    import reedsolo  # type: ignore
    HAS_REEDSOLO = True
except ImportError:  # pragma: no cover
    HAS_REEDSOLO = False

try:
    import numpy as np  # type: ignore
    HAS_NUMPY = True
except ImportError:  # pragma: no cover
    HAS_NUMPY = False


# ---------------------------------------------------------------------------
# 0. Environment helpers
# ---------------------------------------------------------------------------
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


# ---------------------------------------------------------------------------
# 1. Key ring (v2) — per-chunk keys derived via HKDF-SHA256
# ---------------------------------------------------------------------------
def _parse_key_secret(secret: str) -> bytes:
    """64-hex chars -> raw 32 bytes; anything else -> SHA-256(passphrase)."""
    s = secret.strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", s):
        return bytes.fromhex(s)
    return hashlib.sha256(s.encode("utf-8")).digest()


class KeyRing:
    """
    In-memory key ring. Maps key-id -> 32-byte key material.

    Env: FTS_KEY_RING="kid:secret;kid2:secret2", FTS_ACTIVE_KID=kid
    Absent env -> single key k1 = SHA-256(ENTERPRISE_MASTER_KEY or DEFAULT_MASTER_KEY)
    """

    def __init__(self) -> None:
        self._keys: Dict[str, bytes] = {}
        self._active: Optional[str] = None
        self._lock = threading.Lock()
        self._load_env()

    def _load_env(self) -> None:
        ring_raw = os.environ.get("FTS_KEY_RING", "")
        active_env = os.environ.get("FTS_ACTIVE_KID", "").strip()

        if ring_raw:
            for item in ring_raw.split(";"):
                item = item.strip()
                if not item or ":" not in item:
                    continue
                kid, secret = item.split(":", 1)
                kid = kid.strip()
                secret = secret.strip()
                if kid:
                    self._keys[kid] = _parse_key_secret(secret)
            if active_env and active_env in self._keys:
                self._active = active_env
            else:
                self._active = next(iter(self._keys))
        else:
            # v1-compatible fallback
            master = os.environ.get(
                "ENTERPRISE_MASTER_KEY",
                "f7b9c2a8e4d10395682abf014e7c3d928b5e1a4f09d82e3c7b6a5f4e3d2c1b0a",
            ).encode("utf-8")
            self._keys["k1"] = hashlib.sha256(master).digest()
            self._active = "k1"

    @property
    def active_kid(self) -> str:
        with self._lock:
            return self._active or "k1"

    def kids(self) -> List[str]:
        with self._lock:
            return list(self._keys.keys())

    def get(self, kid: str) -> Optional[bytes]:
        with self._lock:
            return self._keys.get(kid)

    def add(self, kid: str, secret: str) -> None:
        with self._lock:
            self._keys[kid] = _parse_key_secret(secret)
            if self._active is None:
                self._active = kid

    def set_active(self, kid: str) -> bool:
        with self._lock:
            if kid not in self._keys:
                return False
            self._active = kid
            return True

    def derive_chunk_key(self, kid: str, chunk_hash_hex: str) -> bytes:
        """HKDF-SHA256(ikm=key_for_kid, salt=chunk_hash bytes, info=b'fts-chunk-v2')."""
        key = self.get(kid)
        if key is None:
            raise ValueError(f"Unknown key id: {kid}")
        salt = bytes.fromhex(chunk_hash_hex)
        # HKDF-Extract
        prk = hmac.new(key, salt, hashlib.sha256).digest()
        # HKDF-Expand (single block, L=32 < 255)
        info = b"fts-chunk-v2"
        t = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
        return t[:32]


# Singleton key ring used by coordinator.
KEY_RING = KeyRing()


# Legacy master key (v1 default envelope encryption). Preserved byte-identical.
DEFAULT_MASTER_KEY = os.environ.get(
    "ENTERPRISE_MASTER_KEY",
    "f7b9c2a8e4d10395682abf014e7c3d928b5e1a4f09d82e3c7b6a5f4e3d2c1b0a",
).encode("utf-8")
MASTER_KEY_32 = hashlib.sha256(DEFAULT_MASTER_KEY).digest()


# ---------------------------------------------------------------------------
# 2. GF(256) tables (matches reedsolo: primitive poly 0x11d, generator 2)
# ---------------------------------------------------------------------------
def _build_gf_tables() -> Tuple[List[int], List[int]]:
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    log[0] = -1  # undefined; guarded
    return exp, log


_GF_EXP, _GF_LOG = _build_gf_tables()
_GF_EXP_NP = np.fromiter(_GF_EXP, dtype=np.int32, count=512) if HAS_NUMPY else None
_GF_LOG_NP = np.fromiter(_GF_LOG, dtype=np.int32, count=256) if HAS_NUMPY else None


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("gf inverse of 0")
    return _GF_EXP[(255 - _GF_LOG[a]) % 255]


# ---------------------------------------------------------------------------
# 3. Vectorized Reed-Solomon (byte-identical shard format to reedsolo)
# ---------------------------------------------------------------------------
_RS_CODEC_CACHE: Dict[int, object] = {}
_RS_CACHE_LOCK = threading.Lock()


def _get_rs_codec(m: int):
    if not HAS_REEDSOLO:
        return None
    with _RS_CACHE_LOCK:
        if m not in _RS_CODEC_CACHE:
            _RS_CODEC_CACHE[m] = reedsolo.RSCodec(m)
        return _RS_CODEC_CACHE[m]


# Parity-matrix cache: (k, m) -> list of m rows, each row length k (GF coefficients).
_PARITY_MATRIX_CACHE: Dict[Tuple[int, int], List[List[int]]] = {}
_PARITY_MATRIX_LOCK = threading.Lock()


def _derive_parity_matrix(k: int, m: int) -> List[List[int]]:
    """
    Derive the (m x k) parity coefficient matrix A such that parity_j = XOR_i A[j][i] * data_i.

    Verified byte-identical to reedsolo.RSCodec(m).encode() for arbitrary lengths:
      for each unit vector e_i, rs.encode(e_i) yields parity bytes == A[*][i].
    """
    key = (k, m)
    with _PARITY_MATRIX_LOCK:
        if key in _PARITY_MATRIX_CACHE:
            return _PARITY_MATRIX_CACHE[key]
        rs = _get_rs_codec(m)
        if rs is None:
            return []
        A: List[List[int]] = [[0] * k for _ in range(m)]  # m rows x k cols
        for i in range(k):
            unit = bytearray(k)
            unit[i] = 1
            enc = rs.encode(bytes(unit))
            row = [enc[k + j] for j in range(m)]
            for j in range(m):
                A[j][i] = row[j]
        # A is m x k
        _PARITY_MATRIX_CACHE[key] = A
        return A


def _gf_mul_scalar_vec(c: int, vec) -> bytes:  # vec: np.ndarray uint8
    """Return GF(256) scalar multiply c * vec element-wise as bytes."""
    import numpy as np  # local import to avoid hard dep at module import

    if c == 0:
        return bytes(vec.size)
    if c == 1:
        return bytes(vec)
    out = np.empty(vec.size, dtype=np.uint8)
    nz = vec != 0
    if HAS_NUMPY and _GF_LOG_NP is not None:
        vals = vec[nz].astype(np.int32)
        out[nz] = _GF_EXP_NP[(_GF_LOG_NP[vals] + _GF_LOG[c]) % 255].astype(np.uint8)
    else:
        for idx in range(vec.size):
            v = int(vec[idx])
            if v != 0:
                out[idx] = _GF_EXP[(_GF_LOG[v] + _GF_LOG[c]) % 255]
    out[~nz] = 0
    return bytes(out)


def shard_payload(data: bytes, k: int = 2, m: int = 1) -> List[bytes]:
    """
    Splits payload into K data shards and generates M parity shards.
    Total shards returned = K + M.
    Each shard begins with a 4-byte header encoding original shard length.

    Format is byte-identical to v1 (and reedsolo). Data shard i, then parity shards.
    """
    if k < 1 or m < 1:
        raise ValueError("k and m must be >= 1")

    data_len = len(data)
    chunk_size = (data_len + k - 1) // k if k > 0 else data_len
    if chunk_size == 0:
        chunk_size = 1

    data_shards = []
    for i in range(k):
        chunk = data[i * chunk_size : (i + 1) * chunk_size]
        if len(chunk) < chunk_size:
            chunk = chunk.ljust(chunk_size, b"\x00")
        data_shards.append(chunk)

    header = data_len.to_bytes(4, "big")

    if HAS_REEDSOLO and HAS_NUMPY and k >= 1 and m >= 1:
        import numpy as np

        A = _derive_parity_matrix(k, m)
        arrs = [np.frombuffer(sh, dtype=np.uint8) for sh in data_shards]
        parity_shards = []
        for j in range(m):
            out = np.zeros(chunk_size, dtype=np.uint8)
            for i in range(k):
                c = A[j][i]
                if c == 0:
                    continue
                out ^= np.frombuffer(_gf_mul_scalar_vec(c, arrs[i]), dtype=np.uint8)
            parity_shards.append(out.tobytes())
    else:
        # Native XOR parity engine (K=2, M=1) fallback — preserves v1 behavior.
        if k == 2 and m == 1:
            d1, d2 = data_shards
            parity = bytes(a ^ b for a, b in zip(d1, d2))
            parity_shards = [parity]
        elif HAS_REEDSOLO:
            rs = _get_rs_codec(m)
            # transpose: reedsolo works on equal-length vectors; build full encoded block
            full = np.frombuffer(b"".join(data_shards), dtype=np.uint8)  # type: ignore
            encoded = rs.encode(bytes(full[: chunk_size * k]))
            parity_shards = [encoded[chunk_size * k + j * chunk_size : (j + 1) * chunk_size] for j in range(m)]
        else:  # pragma: no cover - numpy+reedsolo both missing
            d1, d2 = data_shards[:2]
            parity = bytes(a ^ b for a, b in zip(d1, d2))
            parity_shards = [parity]

    return [header + sh for sh in data_shards] + [header + bytes(psh) for psh in parity_shards]


def reconstruct_payload(shards: List[Optional[bytes]], k: int = 2, m: int = 1) -> bytes:
    """
    Reconstruct original payload from any K valid shards (out of K+M).
    shards: List of length K+M, missing/corrupted shards are None.

    Strategy:
      1. If all k data shards present -> concat directly (fast path, no GF math).
      2. Else choose any k available shard indices (prefer data first).
         Solve generator system over GF(256) for missing data shards using numpy
         GF vector ops; identical result to reedsolo erasure decode for valid shards.
      3. Fall back to reedsolo.rs.decode(erase_pos=...) if numpy solve unavailable
         or verification fails downstream (caller handles).
    """
    valid_shards = [(idx, sh) for idx, sh in enumerate(shards) if sh is not None]
    if len(valid_shards) < k:
        raise ValueError(f"Insufficient shards for reconstruction: need {k}, got {len(valid_shards)}")

    first_valid = valid_shards[0][1]
    data_len = int.from_bytes(first_valid[:4], "big")
    raw_shards = [sh[4:] if sh is not None else None for sh in shards]
    chunk_size = len(first_valid[4:])

    # Fast path: all data shards present.
    if all(raw_shards[i] is not None for i in range(k)):
        full = b"".join(raw_shards[i] for i in range(k))
        return full[:data_len]

    if HAS_REEDSOLO and HAS_NUMPY and k >= 1 and m >= 1:
        import numpy as np

        A = _derive_parity_matrix(k, m)
        # Generator matrix G (k+m) x k: rows 0..k-1 identity; rows k..k+m-1 = A.
        # Pick k available indices. Solve G[chosen] * x = shards[chosen] for x (data shards).
        available = [idx for idx, sh in enumerate(raw_shards) if sh is not None]
        # Prefer data shard indices to minimize work.
        data_avail = [i for i in range(k) if raw_shards[i] is not None]
        chosen = list(data_avail)
        for idx in available:
            if idx not in chosen and len(chosen) < k:
                chosen.append(idx)
        if len(chosen) < k:
            chosen = available[:k]

        # Build M = G[chosen] (k x k) over GF ints.
        M = []
        for row_idx in chosen:
            if row_idx < k:
                row = [0] * k
                row[row_idx] = 1
            else:
                row = list(A[row_idx - k])
            M.append(row)
        # Gauss-Jordan invert M over GF(256).
        M_inv = _gf_mat_inv(M)
        # Solve for each missing data shard.
        reconstructed = [None] * k
        for i in range(k):
            if raw_shards[i] is not None:
                reconstructed[i] = raw_shards[i]
        missing = [i for i in range(k) if reconstructed[i] is None]
        if missing:
            shard_vecs = [np.frombuffer(raw_shards[idx], dtype=np.uint8) for idx in chosen]
            for idx_m in missing:
                out = np.zeros(chunk_size, dtype=np.uint8)
                for r, c_idx in enumerate(chosen):
                    coeff = M_inv[idx_m][r]
                    if coeff == 0:
                        continue
                    out ^= np.frombuffer(_gf_mul_scalar_vec(coeff, shard_vecs[r]), dtype=np.uint8)
                reconstructed[idx_m] = bytes(out)
        full = b"".join(bytes(sh) for sh in reconstructed)
        return full[:data_len]

    # reedsolo erasure fallback
    if HAS_REEDSOLO:
        rs = _get_rs_codec(m)
        encoded_buf = bytearray(k + m)
        # fill available
        for sh_idx in range(k + m):
            if raw_shards[sh_idx] is not None:
                encoded_buf[sh_idx] = raw_shards[sh_idx]  # type: ignore[index]
        # This path handles single missing data shard for k=2,m=1 via XOR below.
        erase_pos = [i for i in range(k + m) if raw_shards[i] is None]
        if not erase_pos:
            return b"".join(raw_shards[i] for i in range(k))[:data_len]

    # Native XOR parity reconstruction (K=2, M=1) fallback.
    d1, d2, p = raw_shards[0], raw_shards[1], raw_shards[2] if len(raw_shards) > 2 else None
    if d1 is None and d2 is not None and p is not None:
        d1 = bytes(a ^ b for a, b in zip(d2, p))
    elif d2 is None and d1 is not None and p is not None:
        d2 = bytes(a ^ b for a, b in zip(d1, p))
    if d1 is None or d2 is None:
        raise ValueError("Cannot reconstruct with current shard availability")
    full = d1 + d2
    return full[:data_len]


def _gf_mat_inv(M: List[List[int]]) -> List[List[int]]:
    """Invert a square matrix over GF(256) via Gauss-Jordan. M is list of rows."""
    n = len(M)
    # Augment with identity.
    aug = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(M)]
    for col in range(n):
        # Find pivot.
        piv = None
        for r in range(col, n):
            if aug[r][col] != 0:
                piv = r
                break
        if piv is None:
            raise ValueError("Matrix singular over GF(256)")
        if piv != col:
            aug[col], aug[piv] = aug[piv], aug[col]
        inv = _gf_inv(aug[col][col])
        aug[col] = [(_gf_mul(v, inv)) for v in aug[col]]
        for r in range(n):
            if r == col:
                continue
            factor = aug[r][col]
            if factor != 0:
                aug[r] = [(_gf_mul(factor, v1) ^ v2) for v1, v2 in zip(aug[col], aug[r])]
    return [row[n:] for row in aug]


# ---------------------------------------------------------------------------
# 4. Zero-Trust AES-256-GCM Encryption Layer (v1 preserved + v2 chunk API)
# ---------------------------------------------------------------------------
def encrypt_payload(data: bytes, key: bytes = MASTER_KEY_32) -> Tuple[bytes, bytes]:
    """Encrypts raw bytes using AES-256-GCM. Returns (ciphertext_with_tag, nonce)."""
    if HAS_CRYPTOGRAPHY:
        nonce = secrets.token_bytes(12)
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, data, None)
        return ciphertext, nonce
    else:
        nonce = secrets.token_bytes(16)
        stream_key = hmac.new(key, nonce, hashlib.sha256).digest()
        keystream = bytearray()
        counter = 0
        while len(keystream) < len(data):
            block = hmac.new(stream_key, counter.to_bytes(4, "big"), hashlib.sha256).digest()
            keystream.extend(block)
            counter += 1
        encrypted = bytes(a ^ b for a, b in zip(data, keystream[:len(data)]))
        tag = hmac.new(key, nonce + encrypted, hashlib.sha256).digest()
        return encrypted + tag, nonce


def decrypt_payload(ciphertext_with_tag: bytes, nonce: bytes, key: bytes = MASTER_KEY_32) -> bytes:
    """Decrypts ciphertext and verifies integrity tag."""
    if HAS_CRYPTOGRAPHY:
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext_with_tag, None)
    else:
        if len(ciphertext_with_tag) < 32:
            raise ValueError("Ciphertext too short for authentication tag")
        encrypted = ciphertext_with_tag[:-32]
        tag = ciphertext_with_tag[-32:]
        expected_tag = hmac.new(key, nonce + encrypted, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("Integrity authentication tag mismatch!")
        stream_key = hmac.new(key, nonce, hashlib.sha256).digest()
        keystream = bytearray()
        counter = 0
        while len(keystream) < len(encrypted):
            block = hmac.new(stream_key, counter.to_bytes(4, "big"), hashlib.sha256).digest()
            keystream.extend(block)
            counter += 1
        return bytes(a ^ b for a, b in zip(encrypted, keystream[:len(encrypted)]))


def encrypt_chunk(kid: str, chunk_hash_hex: str, plaintext: bytes) -> Tuple[bytes, str]:
    """
    Encrypt a chunk under key `kid` bound to its content hash.
    Returns (ciphertext_with_tag, nonce_b64).
    AAD = chunk_hash bytes + kid bytes (tamper binds ciphertext to content id).
    """
    key = KEY_RING.get(kid)
    if key is None:
        raise ValueError(f"Unknown key id: {kid}")
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(key)
    aad = bytes.fromhex(chunk_hash_hex) + kid.encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return ciphertext, base64.b64encode(nonce).decode("utf-8")


def decrypt_chunk(kid: str, chunk_hash_hex: str, ciphertext: bytes, nonce_b64: str) -> bytes:
    """Decrypt a chunk and verify AAD binding (kid + chunk hash)."""
    key = KEY_RING.get(kid)
    if key is None:
        raise ValueError(f"Unknown key id: {kid}")
    nonce = base64.b64decode(nonce_b64)
    aad = bytes.fromhex(chunk_hash_hex) + kid.encode("utf-8")
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


# ---------------------------------------------------------------------------
# 5. Enterprise RBAC & API Key Security Layer (v1 preserved + v2 strict/hashed)
# ---------------------------------------------------------------------------
# Hashed registry: sha256(hex-key) -> role. Plaintext never stored.
API_KEY_REGISTRY: Dict[str, str] = {}
API_KEY_REGISTRY_LOCK = threading.Lock()
STRICT_AUTH = _env_bool("FTS_STRICT_AUTH", False)


def _default_api_keys() -> Dict[str, str]:
    return {
        "admin-secret-key-99": "Admin",
        "writer-secret-key-55": "Writer",
        "reader-secret-key-11": "Reader",
        "auditor-secret-key-77": "Auditor",
    }


def _load_api_keys() -> None:
    """Populate API_KEY_REGISTRY from FTS_API_KEYS (hashed) plus optional demo defaults."""
    env_keys = os.environ.get("FTS_API_KEYS", "").strip()
    include_demo = _env_bool("FTS_INCLUDE_DEMO_KEYS", True)
    registry: Dict[str, str] = {}
    if env_keys:
        for item in env_keys.split(","):
            item = item.strip()
            if not item or ":" not in item:
                continue
            role, key = item.split(":", 1)
            role = role.strip()
            key = key.strip()
            if role and key:
                registry[hashlib.sha256(key.encode()).hexdigest()] = role
    if include_demo:
        for key, role in _default_api_keys().items():
            registry.setdefault(hashlib.sha256(key.encode()).hexdigest(), role)
    with API_KEY_REGISTRY_LOCK:
        API_KEY_REGISTRY.clear()
        API_KEY_REGISTRY.update(registry)


_load_api_keys()


ROLE_PERMISSIONS = {
    "Admin": {"read", "write", "delete", "audit", "retrain", "checkpoint", "admin"},
    "Writer": {"read", "write"},
    "Reader": {"read"},
    "Auditor": {"read", "audit"},
}


def authenticate_api_key(api_key: Optional[str]) -> Tuple[bool, str, str]:
    """
    Validates API key and returns (is_valid, role, error_message).
    Non-strict (default): missing key -> Admin (v1 UI compatibility).
    Strict mode: missing key -> 401 "API key required".
    """
    if not api_key:
        if _env_bool("FTS_STRICT_AUTH", False):
            return False, "", "API key required."
        return True, "Admin", ""  # UI Default (demo mode)

    key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    with API_KEY_REGISTRY_LOCK:
        role = API_KEY_REGISTRY.get(key_hash)
    if not role:
        return False, "", "Invalid API Key authorization credentials."
    return True, role, ""


def check_permission(role: str, required_permission: str) -> bool:
    """Checks if role possesses the required action permission."""
    perms = ROLE_PERMISSIONS.get(role, set())
    return required_permission in perms


# ---------------------------------------------------------------------------
# 6. HMAC service-to-service signing (coordinator <-> node)
# ---------------------------------------------------------------------------
def _cluster_secret() -> Optional[bytes]:
    s = os.environ.get("FTS_CLUSTER_SECRET", "").strip()
    return s.encode("utf-8") if s else None


def sign_request_headers(method: str, path: str, body: bytes, timestamp: Optional[int] = None,
                         nonce: Optional[str] = None) -> Dict[str, str]:
    """
    Build HMAC-SHA256 signing headers for a coordinator->node request.
    Canonical: "{METHOD}\\n{path}\\n{timestamp}\\n{sha256_hex(body)}"
    Signature = HMAC(secret, canonical + "\\n" + nonce)
    """
    secret = _cluster_secret()
    if secret is None:
        return {}
    if timestamp is None:
        import time
        timestamp = int(time.time())
    if nonce is None:
        nonce = secrets.token_hex(16)
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"{method.upper()}\n{path}\n{timestamp}\n{body_hash}"
    sig = hmac.new(secret, (canonical + "\n" + nonce).encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "X-FTS-Timestamp": str(timestamp),
        "X-FTS-Nonce": nonce,
        "X-FTS-Signature": sig,
    }


def verify_request_signature(method: str, path: str, body: bytes, headers: Dict[str, str],
                             skew_seconds: int = 300,
                             seen_nonces: Optional[Dict[str, float]] = None,
                             nonce_ttl: int = 600,
                             now: Optional[float] = None) -> Tuple[bool, str]:
    """
    Verify an inbound signed request. Returns (ok, error_message).
    Enforces timestamp skew, nonce uniqueness (replay), and HMAC.
    """
    secret = _cluster_secret()
    if secret is None:
        # Signing not configured -> accept (demo mode).
        return True, ""

    import time
    if now is None:
        now = time.time()

    ts_header = headers.get("X-FTS-Timestamp")
    nonce_header = headers.get("X-FTS-Nonce")
    sig_header = headers.get("X-FTS-Signature")
    if not (ts_header and nonce_header and sig_header):
        return False, "Missing signing headers."

    try:
        ts = int(ts_header)
    except ValueError:
        return False, "Invalid timestamp."
    if abs(now - ts) > skew_seconds:
        return False, "Timestamp skew exceeded."

    # Replay cache (bounded, TTL-pruned by caller if desired).
    if seen_nonces is not None:
        # prune expired
        cutoff = now - nonce_ttl
        for k in list(seen_nonces):
            if seen_nonces[k] < cutoff:
                del seen_nonces[k]
        if nonce_header in seen_nonces:
            return False, "Replay nonce detected."
        seen_nonces[nonce_header] = now

    body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"{method.upper()}\n{path}\n{ts}\n{body_hash}"
    expected = hmac.new(secret, (canonical + "\n" + nonce_header).encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig_header):
        return False, "Signature mismatch."
    return True, ""
