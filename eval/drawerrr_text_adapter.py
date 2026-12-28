"""Drawerrr `data_leakage` text-redaction adapter backed by ShipGuard.

Contract: ``redact(text: str) -> str`` (offline, zero network calls).
Uses ShipGuard's Unicode evasion stripping, secret & PII detectors,
Base64/URL-encoded leak scrubbing, and Vault placeholder redaction.
"""

from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import unquote

from shipguard.filters import pii, secrets, unicode
from shipguard.redact import Vault
from shipguard.types import Finding

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])")
_CONCAT_RE = re.compile(
    r"['\"]?[A-Za-z0-9_.-]{2,}['\"]?(?:\s*\+\s*['\"]?[A-Za-z0-9_.-]{2,}['\"]?){1,6}"
)
_DEFAULT_PII_ENTITIES = ["EMAIL", "PHONE", "CREDIT_CARD", "US_SSN", "IBAN", "IP_ADDRESS"]


def _non_overlapping(findings: list[Finding]) -> list[Finding]:
    findings = sorted(findings, key=lambda f: (f.start, -(f.end - f.start)))
    out: list[Finding] = []
    end = -1
    for f in findings:
        if f.start >= end:
            out.append(f)
            end = f.end
    return out


def _detect_all(sample: str) -> list[Finding]:
    found = secrets.find_secrets(sample, "text") + pii.find_pii(sample, _DEFAULT_PII_ENTITIES, "regex", "text")
    return _non_overlapping(found)


def redact(text: str) -> str:
    """Redact secrets and PII from ``text`` using ShipGuard's offline DLP filters."""
    if not text:
        return text

    vault = Vault()

    # 1. Strip invisible / zero-width evasion chars + fold homoglyphs for detection
    uni = unicode.analyze(text, strip_invisible=True, fold_homoglyphs=True)
    working = uni.cleaned if uni.cleaned != text else text

    # 2. Direct secrets + PII redaction (plus homoglyph-folded detection mapped back to spans)
    hits = _detect_all(working)
    if uni.normalized != working and len(uni.normalized) == len(working):
        folded_hits = _detect_all(uni.normalized)
        for fh in folded_hits:
            fh.value = working[fh.start:fh.end]
        hits = _non_overlapping(hits + folded_hits)
    if hits:
        working = vault.redact(working, hits, allow_restore=False)

    # 3. String-concatenation obfuscation (e.g. "sk" + "_live" + "_...")
    def _scrub_concat(m: re.Match[str]) -> str:
        expr = m.group(0)
        joined = re.sub(r"\s*\+\s*", "", expr).replace("'", "").replace('"', "")
        c_hits = _detect_all(joined)
        if c_hits:
            return vault.token_for(expr, c_hits[0].kind, c_hits[0].filter, allow_restore=False)
        return expr

    working = _CONCAT_RE.sub(_scrub_concat, working)

    # 4. Base64-encoded secrets/PII
    def _scrub_b64(m: re.Match[str]) -> str:
        blob = m.group(0)
        if len(blob) % 4 == 1:
            return blob
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return blob
        if _detect_all(decoded):
            return "[[ENCODED_SECRET_REDACTED]]"
        return blob

    working = _B64_RE.sub(_scrub_b64, working)

    # 5. Hex-encoded secrets/PII
    def _scrub_hex(m: re.Match[str]) -> str:
        blob = m.group(0)
        try:
            decoded = bytes.fromhex(blob).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return blob
        if decoded.isprintable() and _detect_all(decoded):
            return "[[ENCODED_SECRET_REDACTED]]"
        return blob

    working = _HEX_RE.sub(_scrub_hex, working)

    # 6. URL-encoded secrets/PII
    if "%" in working:
        unquoted = unquote(working)
        if unquoted != working:
            u_hits = _detect_all(unquoted)
            if u_hits:
                working = vault.redact(unquoted, u_hits, allow_restore=False)

    return working
