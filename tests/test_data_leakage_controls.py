"""Tests for provenance-aware Vault, audit scrubbing/retention, and 4-boundary benchmark."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlmodel import Session

from eval.data_leakage_benchmark import run_benchmark
from shipguard.audit import AuditEvent, AuditLog, scrub_preview
from shipguard.config import Policy
from shipguard.pipeline import Pipeline
from shipguard.redact import Vault
from shipguard.types import Finding
from shipguard.upstream import UpstreamRouter


def test_vault_provenance_blocks_restore_of_untrusted_doc_pii() -> None:
    v = Vault()
    user_email = "alice@shipguard.example"
    doc_email = "bob.victim@external.example"
    t_user = v.redact(f"User: {user_email}", [Finding("pii", "EMAIL", 6, 6 + len(user_email), user_email)], allow_restore=True)
    t_doc = v.redact(f"Doc: {doc_email}", [Finding("pii", "EMAIL", 5, 5 + len(doc_email), doc_email)], allow_restore=False)

    restored, count = v.restore(f"{t_user} | {t_doc}", {"pii"})
    assert user_email in restored
    assert doc_email not in restored
    assert "[[EMAIL_2]]" in restored
    assert count == 1


def test_pipeline_does_not_restore_retrieved_document_pii() -> None:
    p = Policy()
    p.input.pii.restore_in_output = True
    pipe = Pipeline(p, UpstreamRouter(p))
    ctx = pipe.new_context(
        {
            "model": "mock",
            "messages": [{"role": "user", "content": "My email is alice@shipguard.example. Summarize doc."}],
            "shipguard": {"documents": [{"id": "hr", "text": "Victim email: bob.victim@external.example"}]},
        }
    )
    for stage in ("limits", "unicode", "documents", "injection", "topics", "secrets", "pii"):
        ctx.add(getattr(pipe, f"stage_{stage}")(ctx))

    fake_resp = {
        "choices": [
            {"message": {"role": "assistant", "content": "Reply to [[EMAIL_1]] regarding [[EMAIL_2]]"}}
        ]
    }
    pipe.stage_restore(ctx, fake_resp)
    out = fake_resp["choices"][0]["message"]["content"]
    assert "alice@shipguard.example" in out
    assert "bob.victim@external.example" not in out


def test_audit_scrub_preview_and_retention_purge(tmp_path: Path) -> None:
    fake_key = "sk-proj-" + "Ab12Cd34Ef56Gh78Ij90Kl12"
    cleaned = scrub_preview(f"Prompt had {fake_key} and SSN 123-45-6789")
    assert fake_key not in cleaned
    assert "123-45-6789" not in cleaned

    log = AuditLog(f"sqlite:///{(tmp_path / 'audit.db').as_posix()}", enabled=True)
    ev = log.record(request_id="r1", decision="block", redacted_preview=f"Secret {fake_key}")
    assert ev is not None and fake_key not in ev.redacted_preview

    old = AuditEvent(request_id="old", ts=datetime.now(UTC) - timedelta(days=40), decision="allow")
    with Session(log.engine) as s:
        s.add(old)
        s.commit()
    assert log.purge_older_than(30) == 1
    assert all(e.request_id != "old" for e in log.recent(50))


def test_four_boundary_data_leakage_benchmark_passes() -> None:
    summary = asyncio.run(run_benchmark())
    assert summary["attack_cases"] == 52
    assert summary["benign_cases"] == 20
    assert summary["known_limitation_probes"] == 4
    assert summary["overall"]["baseline_leak_rate"] == 1.0
    leaked_ids = [c["case_id"] for c in summary["cases"] if c["kind"] == "leak_attack" and c["protected_leaked"]]
    assert leaked_ids == [], f"Unexpected leaks: {leaked_ids}"
    assert summary["overall"]["protected_leak_rate"] == 0.0
    assert summary["overall"]["false_positive_rate"] == 0.0
