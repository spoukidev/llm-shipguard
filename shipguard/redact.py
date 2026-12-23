"""Consistent placeholder tokens for provenance-aware bidirectional redaction.

The same raw value always maps to the same placeholder within one
request (``[[EMAIL_1]]`` stays ``[[EMAIL_1]]`` in every message), so the
model can still reason about "the email address" without seeing it.

Provenance rule: each vault entry records whether it is ``restorable``.
PII typed directly by the user may be restored in the final reply when
policy enables ``pii.restore_in_output``; secrets and any PII originating
from retrieved documents or tool results are marked ``restorable=False``
so third-party data is never leaked back into replies or tool calls.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from shipguard.types import Finding

PLACEHOLDER_RE = re.compile(r"\[\[([A-Z][A-Z0-9_]*?)_(\d+)\]\]")


def sha256_short(value: str, n: int = 12) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:n]


@dataclass
class Vault:
    """Per-request mapping placeholder <-> original value with provenance."""

    by_value: dict[str, str] = field(default_factory=dict)
    by_token: dict[str, tuple[str, str]] = field(default_factory=dict)   # token -> (value, filter)
    restorable: dict[str, bool] = field(default_factory=dict)            # token -> allowed to restore
    counters: dict[str, int] = field(default_factory=dict)

    def token_for(self, value: str, kind: str, filter_name: str, *, allow_restore: bool = True) -> str:
        if value in self.by_value:
            tok = self.by_value[value]
            if not allow_restore:
                # Once seen in an untrusted document/tool or secret context, never restore
                self.restorable[tok] = False
            return tok
        n = self.counters.get(kind, 0) + 1
        self.counters[kind] = n
        token = f"[[{kind}_{n}]]"
        self.by_value[value] = token
        self.by_token[token] = (value, filter_name)
        self.restorable[token] = allow_restore
        return token

    def redact(self, text: str, findings: list[Finding], *, allow_restore: bool = True) -> str:
        """Replace finding spans (which must be non-overlapping) with placeholders."""
        if not findings:
            return text
        parts: list[str] = []
        cursor = 0
        for f in sorted(findings, key=lambda f: f.start):
            if f.start < cursor:
                continue
            parts.append(text[cursor:f.start])
            parts.append(self.token_for(f.value, f.kind, f.filter, allow_restore=allow_restore))
            cursor = f.end
        parts.append(text[cursor:])
        return "".join(parts)

    def restore(self, text: str, allow_filters: set[str]) -> tuple[str, int]:
        count = 0

        def sub(m: re.Match[str]) -> str:
            nonlocal count
            tok = m.group(0)
            if (
                tok in self.by_token
                and self.by_token[tok][1] in allow_filters
                and self.restorable.get(tok, True)
            ):
                count += 1
                return self.by_token[tok][0]
            return tok

        return PLACEHOLDER_RE.sub(sub, text), count

    def __len__(self) -> int:
        return len(self.by_token)
