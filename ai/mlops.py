"""
MLOps helpers — FaultTolerant Storage v2.

  * ModelRegistry — versioned, checksummed model artifacts (joblib) persisted to
    disk so models survive restarts (replaces pure-in-memory, synthetic-only models).
  * Drift detection — compares a live telemetry window against the baseline
    statistics captured at training time; surfaces drift_index + per-feature z-scores.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import joblib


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


@dataclass
class ModelMeta:
    name: str
    version: str
    created_at: str
    sha256: str
    records_used: int = 0
    metrics: Dict[str, float] = field(default_factory=dict)
    notes: str = ""

    def to_dict(self) -> Dict:
        return asdict(self)


class ModelRegistry:
    """
    Layout: <root>/<name>/vNNNN.joblib  +  <root>/<name>/vNNNN.meta.json

    Versions are zero-padded ints; next version = max(existing) + 1.
    load_latest() verifies the SHA-256 checksum before returning.
    """

    def __init__(self, root_dir: str) -> None:
        self.root = root_dir
        self._writable = False
        try:
            os.makedirs(root_dir, exist_ok=True)
            # probe write
            probe = os.path.join(root_dir, ".write_probe")
            with open(probe, "w") as f:
                f.write("ok")
            os.remove(probe)
            self._writable = True
        except Exception:
            self._writable = False

    def _model_dir(self, name: str) -> str:
        return os.path.join(self.root, name)

    def _next_version(self, name: str) -> str:
        mdir = self._model_dir(name)
        best = 0
        if os.path.isdir(mdir):
            for entry in os.listdir(mdir):
                m = re.fullmatch(r"v(\d+)\.meta\.json", entry)
                if m:
                    best = max(best, int(m.group(1)))
        return f"v{best + 1:04d}"
    def save(self, name: str, payload: Any, metadata: Optional[Dict] = None) -> Optional[ModelMeta]:
        """Persist a model artifact + metadata. Returns Meta or None if not writable."""
        if not self._writable:
            return None
        version = self._next_version(name)
        mdir = self._model_dir(name)
        os.makedirs(mdir, exist_ok=True)
        artifact_path = os.path.join(mdir, f"{version}.joblib")
        joblib.dump(payload, artifact_path)
        with open(artifact_path, "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        meta = ModelMeta(
            name=name, version=version,
            created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            sha256=sha,
            records_used=int((metadata or {}).get("records_used", 0)),
            metrics=(metadata or {}).get("metrics", {}),
            notes=(metadata or {}).get("notes", ""),
        )
        with open(os.path.join(mdir, f"{version}.meta.json"), "w") as f:
            json.dump(meta.to_dict(), f, indent=2)
        return meta

    def load_latest(self, name: str) -> Tuple[Optional[Any], Optional[ModelMeta]]:
        """Load the latest verified artifact for `name`, or (None, None)."""
        mdir = self._model_dir(name)
        if not os.path.isdir(mdir):
            return None, None
        best = -1
        best_meta = None
        for entry in os.listdir(mdir):
            m = re.fullmatch(r"v(\d+)\.meta\.json", entry)
            if m:
                v = int(m.group(1))
                if v > best:
                    best = v
                    best_meta = entry
        if best < 0:
            return None, None
        meta_path = os.path.join(mdir, best_meta)
        with open(meta_path) as f:
            meta = ModelMeta(**json.load(f))
        artifact_path = os.path.join(mdir, f"{meta.version}.joblib")
        if not os.path.exists(artifact_path):
            return None, meta
        # verify checksum
        with open(artifact_path, "rb") as f:
            actual = hashlib.sha256(f.read()).hexdigest()
        if actual != meta.sha256:
            return None, meta  # corrupted
        try:
            payload = joblib.load(artifact_path)
        except Exception:
            return None, meta
        return payload, meta

    def list(self, name: str) -> List[ModelMeta]:
        mdir = self._model_dir(name)
        out: List[ModelMeta] = []
        if not os.path.isdir(mdir):
            return out
        for entry in os.listdir(mdir):
            if entry.endswith(".meta.json"):
                with open(os.path.join(mdir, entry)) as f:
                    out.append(ModelMeta(**json.load(f)))
        out.sort(key=lambda m: m.version)
        return out


class DriftDetector:
    """
    Compares a sliding window of live telemetry feature means against baseline
    statistics captured when the failure/latency models were trained.

    drift_index = max over features of |window_mean - baseline_mean| / (baseline_std + eps)
    drifted = drift_index > threshold
    """

    def __init__(self, baseline_stats: Dict[str, Dict[str, float]],
                 threshold: float = 1.0) -> None:
        self.baseline = baseline_stats
        self.threshold = threshold
        self.last: Optional[Dict] = None

    def evaluate(self, window: Dict[str, List[float]]) -> Dict:
        features = {}
        drift_index = 0.0
        top_feature = None
        for feat, base in self.baseline.items():
            vals = window.get(feat, [])
            if not vals:
                continue
            w_mean = sum(vals) / len(vals)
            b_mean = base["mean"]
            b_std = base["std"] + 1e-9
            z = abs(w_mean - b_mean) / b_std
            features[feat] = {
                "window_mean": round(w_mean, 4),
                "baseline_mean": round(b_mean, 4),
                "baseline_std": round(base["std"], 4),
                "z": round(z, 4),
            }
            if z > drift_index:
                drift_index = z
                top_feature = feat
        drifted = drift_index > self.threshold
        result = {
            "drift_index": round(drift_index, 4),
            "drifted": drifted,
            "threshold": self.threshold,
            "features": features,
            "top_feature": top_feature,
            "evaluated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        self.last = result
        return result
