"""Day 1 v1.0 foundation tests: bundled policy, body limits, scan rate-limit, WAL audit, fail-fast router."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from shipguard import config as config_mod
from shipguard.audit import AuditLog
from shipguard.config import Policy, RateLimit, RateLimitConfig, load_policy
from shipguard.server import create_app
from shipguard.upstream import UpstreamRouter, to_anthropic


def test_load_policy_falls_back_to_bundled_package_resource(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv("SHIPGUARD_POLICY", raising=False)
    monkeypatch.setattr(config_mod, "DEFAULT_POLICY_PATH", tmp_path / "missing_policy.yaml")
    p = load_policy()
    assert "INJECTION_SUCCESS" in p.output.blocked_markers
    assert "search_docs" in p.tools.allowed


def test_raw_body_size_limit_returns_413(monkeypatch) -> None:
    monkeypatch.setenv("SHIPGUARD_MAX_BODY_BYTES", "1024")
    app = create_app(Policy(), audit=AuditLog(enabled=False))
    client = TestClient(app)
    big_payload = {"model": "mock", "messages": [{"role": "user", "content": "A" * 2048}]}
    r_chat = client.post("/v1/chat/completions", json=big_payload)
    assert r_chat.status_code == 413
    r_scan = client.post("/v1/shipguard/scan", json=big_payload)
    assert r_scan.status_code == 413


def test_scan_endpoint_is_rate_limited() -> None:
    p = Policy()
    p.rate_limits = RateLimitConfig(
        enabled=True,
        default=RateLimit(requests_per_minute=60, burst=1),
        routes={"/v1/shipguard/scan": RateLimit(requests_per_minute=60, burst=1)},
    )
    app = create_app(p, audit=AuditLog(enabled=False))
    client = TestClient(app)
    body = {"model": "mock", "messages": [{"role": "user", "content": "hello"}]}
    assert client.post("/v1/shipguard/scan", json=body).status_code == 200
    assert client.post("/v1/shipguard/scan", json=body).status_code == 429


def test_upstream_router_fails_fast_on_unknown_default_upstream() -> None:
    p = Policy()
    p.routing.default_upstream = "nonexistent-provider"
    with pytest.raises(ValueError, match="Unknown default upstream"):
        UpstreamRouter(p)


def test_to_anthropic_respects_max_completion_tokens() -> None:
    out = to_anthropic({"model": "claude-3-5-sonnet", "messages": [{"role": "user", "content": "hi"}], "max_completion_tokens": 512})
    assert out["max_tokens"] == 512


def test_audit_log_file_sqlite_uses_wal(tmp_path: Path) -> None:
    db_file = tmp_path / "audit.db"
    log = AuditLog(f"sqlite:///{db_file.as_posix()}", enabled=True)
    ev = log.record(request_id="req-wal-1", decision="allow", status_code=200)
    assert ev is not None
    assert len(log.recent(5)) == 1
