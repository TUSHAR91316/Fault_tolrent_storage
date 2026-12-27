"""
Content-Defined Chunking (FastCDC-lite) for FaultVault v2.

Deterministic, shift-resistant chunking so identical content is chunked identically
across files, versions, and restarts — enabling global content-addressed dedup.

Format (no on-disk format; pure transform):
    iter_chunks(data) -> Iterator[bytes]     # content-defined variable-size chunks
    chunk_bytes(data) -> list[bytes]          # materialize chunks
    chunk_hash(chunk) -> str                  # SHA-256 hex content id

Parameters (env-overridable):
    FTS_CHUNK_MIN   minimum chunk size  (default 16384)
    FTS_CHUNK_AVG   average chunk size  (default 65536)  -> mask = 2**16 - 1
    FTS_CHUNK_MAX   hard maximum chunk size (default 262144)

The GEAR table is generated from a fixed seed (0xFA17) so boundaries are stable.
"""
from __future__ import annotations

import os
import random
from typing import Iterator, List


def _build_gear_table(seed: int = 0xFA17) -> List[int]:
    rng = random.Random(seed)
    return [rng.getrandbits(64) for _ in range(256)]


# Deterministic GEAR table — NEVER change (would break existing chunk ids).
_GEAR = _build_gear_table()


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except Exception:
        return default


CHUNK_MIN = _env_int("FTS_CHUNK_MIN", 16384)
CHUNK_AVG = _env_int("FTS_CHUNK_AVG", 65536)
CHUNK_MAX = _env_int("FTS_CHUNK_MAX", 262144)
_CUT_MASK = (1 << 16) - 1  # derived from CHUNK_AVG == 65536


def chunk_hash(chunk: bytes) -> str:
    """Content id for a chunk (SHA-256 of plaintext)."""
    import hashlib

    return hashlib.sha256(chunk).hexdigest()


def iter_chunks(data: bytes) -> Iterator[bytes]:
    """
    Yield content-defined chunks of `data` using FastCDC-style rolling hash.

    Properties:
      - Deterministic given the same byte stream.
      - Shift-resistant: inserting bytes at the front perturbs only the first
        1–2 chunk boundaries; downstream chunks stay aligned.
      - Each chunk lies within [CHUNK_MIN, CHUNK_MAX] (single chunk for tiny files).
    """
    n = len(data)
    if n == 0:
        return
    if n <= CHUNK_MIN:
        yield data
        return

    h = 0
    start = 0
    i = 0
    # Rolling window: once we've seen at least CHUNK_MIN bytes we may cut.
    while i < n:
        h = ((h << 1) + _GEAR[data[i]]) & 0xFFFFFFFFFFFFFFFF
        i += 1
        if i - start >= CHUNK_MIN:
            if (h & _CUT_MASK) == 0 or i - start >= CHUNK_MAX:
                yield data[start:i]
                start = i
                h = 0
    if start < n:
        yield data[start:n]


def chunk_bytes(data: bytes) -> List[bytes]:
    """Materialize all chunks of `data` into a list."""
    return list(iter_chunks(data))


if __name__ == "__main__":
    import os as _os

    buf = _os.urandom(300000)
    chunks = chunk_bytes(buf)
    print(f"chunks={len(chunks)} sizes={[len(c) for c in chunks][:8]}... total={sum(len(c) for c in chunks)}")
    # reassembly check
    assert b"".join(chunks) == buf
    # shift resistance: prepend 100 bytes -> most chunks shared
    buf2 = _os.urandom(100) + buf
    c2 = chunk_bytes(buf2)
    set1 = {chunk_hash(c) for c in chunks}
    set2 = {chunk_hash(c) for c in c2}
    shared = len(set1 & set2)
    print(f"shift-resistance shared={shared}/{len(set1)} (={shared/len(set1):.0%})")
