"""
Multi-signal threat engine — FaultTolerant Storage v2.

Combines deterministic rules, binary/entropy heuristics, base64 de-obfuscation
and the online incremental ML classifier into a single explainable risk score:

    risk = 1 - Π(1 - w_i)      (noisy-OR over signals)

Threshold FTS_THREAT_THRESHOLD (default 0.6) → malicious.

Every signal contributes a human-readable reason, so AI blocks are actionable
rather than opaque.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import math
import os
import re
from typing import Dict, List, Tuple

# Incremental ML classifier (Pattern 2) — dual-mode import.
try:
    from .models import security_classifier  # type: ignore
except ImportError:  # pragma: no cover
    from models import security_classifier  # type: ignore


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except Exception:
        return default


THREAT_THRESHOLD = _env_float("FTS_THREAT_THRESHOLD", 0.6)

# ---------------------------------------------------------------------------
# Rule set (regex -> (weight, reason))
# ---------------------------------------------------------------------------
_RULES: List[Tuple[re.Pattern, float, str]] = [
    # SQL injection
    (re.compile(r"(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b)", re.I), 0.72, "SQL injection pattern (union/select)"),
    (re.compile(r";\s*(drop|delete|insert|update|truncate|alter)\b", re.I), 0.78, "SQL injection (destructive statement)"),
    (re.compile(r"\bor\s+1\s*=\s*1\b", re.I), 0.70, "SQL injection (tautology '1=1')"),
    (re.compile(r"--\s*$|#\s*$|/\*", re.I), 0.55, "SQL comment injection"),
    # XSS
    (re.compile(r"<\s*script\b", re.I), 0.80, "XSS (<script> tag)"),
    (re.compile(r"\bon\w+\s*=", re.I), 0.74, "XSS (event handler attribute)"),
    (re.compile(r"javascript\s*:", re.I), 0.72, "XSS (javascript: URL)"),
    # Command injection / shell
    (re.compile(r";\s*(rm|wget|curl|nc|ncat|bash|sh|python|perl)\b", re.I), 0.82, "Command injection"),
    (re.compile(r"\|\s*(sh|bash|python|perl|nc|ncat)\b", re.I), 0.80, "Pipe-to-shell"),
    (re.compile(r"`[^\`]+`|\$\([^)]+\)", re.I), 0.76, "Shell command substitution"),
    # Reverse shell / remote code
    (re.compile(r"/dev/tcp/", re.I), 0.86, "Reverse shell (/dev/tcp)"),
    (re.compile(r"\bnc\b.*[-e|c]", re.I), 0.82, "Netcat reverse shell (-e/-c)"),
    (re.compile(r"bash\s+-i", re.I), 0.80, "Interactive bash reverse shell"),
    (re.compile(r"powershell\s+(-enc|-encodedcommand|frombase64string)", re.I), 0.84, "PowerShell encoded command"),
    # Ransomware / extortion notes
    (re.compile(r"your files (have been|are) encrypted", re.I), 0.88, "Ransomware note"),
    (re.compile(r"(decrypt|restore).*\b(bitcoin|btc|monero|wallet)\b", re.I), 0.84, "Ransomware (crypto payment demand)"),
    (re.compile(r"\b(\.locked|\.crypt|\.encrypted|\.ransom|\.wncry)\b", re.I), 0.72, "Ransomware file extension"),
    # Webshell / script injection
    (re.compile(r"\beval\s*\(\s*\$_?(POST|GET|REQUEST)\b", re.I), 0.86, "PHP webshell (eval superglobal)"),
    (re.compile(r"base64_decode\s*\(", re.I), 0.70, "PHP base64_decode (obfuscation)"),
    (re.compile(r"\bsystem\s*\(|shell_exec\s*\(|passthru\s*\(", re.I), 0.76, "PHP command execution function"),
    # Generic baseline markers (preserve v1 behavior)
    (re.compile(r"suspicious_pattern_type", re.I), 1.0, "Explicit baseline threat marker"),
    (re.compile(r"flagged_unsafe_pattern", re.I), 1.0, "Explicit baseline threat marker"),
]


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: Dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _extract_base64_runs(text: str) -> List[str]:
    """Find long base64-looking runs worth de-obfuscating."""
    runs = re.findall(r"[A-Za-z0-9+/]{20,}={0,2}", text)
    out = []
    for r in runs:
        # only keep runs that decode to something non-trivial
        try:
            dec = base64.b64decode(r, validate=True)
            if len(dec) >= 8:
                out.append(r)
        except Exception:
            continue
    return out


def analyze(content: str, filename: str | None = None,
            content_bytes: bytes | None = None) -> Dict:
    """
    Analyze content for threats.

    Returns:
        {"malicious": bool, "risk_score": float, "reasons": [str],
         "signals": {signal_name: {weight, triggered, detail}}}
    """
    reasons: List[str] = []
    signals: Dict[str, dict] = {}
    score = 0.0  # noisy-OR accumulator

    def _add(name: str, weight: float, detail: str = "") -> None:
        nonlocal score
        signals[name] = {"weight": weight, "triggered": True, "detail": detail}
        score = 1.0 - (1.0 - score) * (1.0 - weight)
        if detail:
            reasons.append(f"{name}: {detail}")
        else:
            reasons.append(name)

    lower = content.lower()

    # 1. Rule-based pattern matching on text.
    for pattern, weight, reason in _RULES:
        m = pattern.search(content)
        if m:
            excerpt = m.group(0)[:60]
            _add("rule", weight, f"{reason} (matched '{excerpt}')")

    # 2. Base64 de-obfuscation: decode candidate runs, run rules on decoded text.
    for b64 in _extract_base64_runs(content):
        try:
            decoded = base64.b64decode(b64, validate=True)
            dec_text = decoded.decode("utf-8", errors="ignore")
            for pattern, weight, reason in _RULES:
                if pattern.search(dec_text):
                    _add("base64_deobfuscation", min(1.0, weight * 0.9 + 0.1),
                         f"{reason} (in base64-decoded payload)")
                    break  # count once per run
        except Exception:
            continue

    # 3. Binary / magic-byte signals (from raw bytes when available).
    magic_hits: List[str] = []
    data = content_bytes
    if data is None:
        data = content.encode("utf-8", errors="ignore")
    if data[:4] == b"\x7fELF":
        magic_hits.append("ELF executable")
    if data[:2] == b"MZ":
        magic_hits.append("PE/DOS executable (MZ)")
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        magic_hits.append("Mach-O executable")
    if b"/JavaScript" in data or b"/Launch" in data:
        magic_hits.append("PDF with JavaScript/Launch action")
    for m in magic_hits:
        _add("magic_bytes", 0.75 if "PDF" not in m else 0.60, m)

    # 4. Entropy (high entropy on binary-ish content raises risk modestly).
    entropy = _shannon_entropy(data)
    if entropy > 7.6:
        _add("high_entropy", 0.30, f"Shannon entropy {entropy:.2f}/8 (packed or encrypted)")

    # 5. Online incremental ML classifier (Pattern 2).
    try:
        is_suspicious, confidence = security_classifier.scan_content(content)
        if is_suspicious:
            ml_weight = 0.5 + 0.5 * float(confidence)
            _add("ml_classifier", ml_weight,
                 f"incremental NB classifier (confidence {confidence:.2f})")
    except Exception:
        pass

    # 6. Filename double-extension heuristic.
    if filename:
        parts = filename.split(".")
        if len(parts) >= 3:
            ext = parts[-1].lower()
            prev = parts[-2].lower()
            if ext in ("exe", "dll", "bat", "cmd", "ps1", "sh", "py", "js", "vbs") \
               and prev in ("pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "png"):
                _add("double_extension", 0.55,
                     f"double extension '{prev}.{ext}' disguises executable")

    malicious = score >= THREAT_THRESHOLD
    return {
        "malicious": malicious,
        "risk_score": round(score, 4),
        "threshold": THREAT_THRESHOLD,
        "reasons": reasons,
        "signals": signals,
    }
