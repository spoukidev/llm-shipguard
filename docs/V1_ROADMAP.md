# LLM-ShipGuard v1.0 — Architecture, Threat Model & 7-Day Roadmap

## Target Architecture (v1.0)

```
Client / Agent SDK (OpenAI-compatible)
        │
        ▼
┌──────────────────────────────────────────────────────────────────────┐
│                      LLM-ShipGuard Gateway v1.0                      │
│  1. Edge Guards: Auth (constant-time), Raw Body Limit, Rate Limiter  │
│  2. Request Pipeline:                                                │
│     Limits ─► Unicode/NFKC ─► Structured Docs (RAG) ─► Injection     │
│     ─► Topics ─► Secrets/PII Vault ─► Spotlight ─► Canary ─► Tools   │
│  3. Upstream Router: OpenAI · Anthropic · vLLM · Ollama · Mock       │
│  4. Response Pipeline (Sync + Sliding-Window SSE Streaming):         │
│     Tool-Call Policy ─► Canary Check ─► Output Policy/Links          │
│     ─► Output Redaction ─► Vault Restore                             │
│  5. Async Audit Trail (SQLite WAL / Postgres) + Interactive Console  │
└──────────────────────────────────────────────────────────────────────┘
```

## Threat Model Scope
1. **Direct & Indirect Prompt Injection** (user prompts, retrieved RAG documents, tool outputs, encoded/Unicode payloads).
2. **Data & Credential Exfiltration** (secrets/PII in prompts, completions, `tool_calls` arguments, Markdown/HTML image beacons, untrusted hosts).
3. **System Prompt Extraction** (canary leakage in raw/base64/hex forms, verbatim n-gram overlap).
4. **Abuse & Availability** (unbounded HTTP payloads, unthrottled `/scan`, unique-client rate-limiter floods, sync DB blocking).
5. **Supply-Chain & Tool Misuse** (disallowed tools/tool_choice, unsafe URL schemes, poisoned MCP tool descriptions).

---

## 7-Day Sprint Tracker

- [x] **Day 1 — Architecture, Threat Model & Packaging Foundation** (`v1/day1-foundation`)
  - Bundle `default_policy.yaml` inside `shipguard/` via `importlib.resources` + `py.typed` + CI wheel smoke test.
  - Async-safe `AuditLog` (`asyncio.to_thread`) + SQLite WAL/busy-timeout + Postgres URL compatibility.
  - Edge hardening: raw HTTP body-size cap (`413`), rate-limiting on `/v1/shipguard/scan`, narrowed `502` exception handling.
  - Fail-fast `UpstreamRouter` on unknown `default_upstream` + `max_completion_tokens` in Anthropic adapter.
- [ ] **Day 2 — True SSE Streaming Guardrails (Part 1: Upstream Streaming & Sliding Window)**
  - Add `stream_complete()` to `OpenAICompatibleUpstream`, `AnthropicUpstream`, and `MockUpstream`.
  - Implement buffered sliding-window scanner for real-time secret/PII redaction and canary/marker mid-stream abort.
- [ ] **Day 3 — True SSE Streaming Guardrails (Part 2: Streaming `tool_calls` & Integration Tests)**
  - Accumulate and policy-check streamed `tool_calls` deltas before emitting, plus end-to-end streaming tests.
- [ ] **Day 4 — Unified Stack Integration (RAG + MCP Pre-Flight Adapters)**
  - Native RAG corpus sanitization stage (`ragshield`-compatible rules) and MCP tool-manifest pre-flight verification (`toollint`/`skillguard`-compatible checks).
- [ ] **Day 5 — Interactive "Attack vs. Defend" Security Console**
  - Upgrade dashboard with live Attack vs. Defend playground, stage-by-stage decision traces, latency metrics, and SARIF/JSON audit export.
- [ ] **Day 6 — Expanded Adversarial Benchmark & CI Regression Gate**
  - Add streaming, tool-call exfil, Unicode/homoglyph, and multi-turn holdout cases; enforce ASR/FPR/p95 regression gate in CI.
- [ ] **Day 7 — Production Hardening & `v1.0.0` Release**
  - Production Docker/Compose profile, architecture diagrams, PyPI-ready wheel, updated README, and `v1.0.0` tag.
