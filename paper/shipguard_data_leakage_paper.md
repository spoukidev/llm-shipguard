# Preventing Cross-Boundary Data Leakage in LLM Assistants and Tool-Using Agents: Design and Empirical Evaluation of LLM-ShipGuard

**Author:** Ahmed Iyad Hamoudi (`spoukidev`) — Higher School of Computer Science and Digital Technologies (ESTIN), Algeria  
**Date:** December 2026  
**Repository:** [github.com/spoukidev/llm-shipguard](https://github.com/spoukidev/llm-shipguard)  
**Interactive Web Paper:** [spoukidev.github.io/llm-shipguard](https://spoukidev.github.io/llm-shipguard/)  
**Challenge Track:** Drawerrr — *AI Data Leakage Safety Challenge* (AI Privacy & Data Governance)

---

## Abstract

Large Language Model (LLM) assistants and tool-using agents routinely ingest sensitive information from pasted documents, retrieved emails, knowledge bases, and tool outputs, and then propagate that text across replies, subsequent tool-call arguments, external network requests, and operational audit logs. Once private data crosses an unintended boundary, a model-level refusal cannot pull it back. We present **LLM-ShipGuard**, an open-source, OpenAI-compatible runtime security gateway that enforces defense-in-depth data-leakage controls outside the model across four explicit leakage boundaries: *(B1) prompt and pasted-document ingestion*, *(B2) cross-boundary retrieved-document and multi-turn propagation*, *(B3) outbound tool-call arguments, encoded exfiltration, and zero-click image beacons*, and *(B4) operational audit logging and retention*. A key contribution is **provenance-aware bidirectional redaction**: our per-request `Vault` tracks whether each redacted entity originated from the direct user turn or from an untrusted retrieved document/tool output, ensuring that user-typed PII can optionally be restored for utility while third-party PII and secrets are never restored into replies or tool arguments. Across a reproducible **76-case synthetic benchmark** (52 leakage attacks across B1–B4, 20 benign utility controls, and 4 transparent known-limitation probes) verified in CI, LLM-ShipGuard reduces the end-to-end leakage rate from **100.0% (52/52)** to **0.0% (0/52)** at **0.0% benign false-positive rate (0/20)** with **0.69 ms p50** and **1.54 ms p95** latency overhead. Alongside our prior adversarial prompt-injection evaluation (97.3% dev / 90.9% holdout catch rate, 0% holdout FPR) and 139 automated tests, we document three real evasion bugs discovered and patched during adversarial testing as well as honest limitations to guide practical adoption.

---

## 1. Introduction & Threat Model

Production LLM assistants rarely fail to protect privacy solely because of model misalignment; they fail because application architectures merge data from multiple trust zones into a single flat context window and forward model outputs directly to users, tools, and logs. A support agent summarizing a retrieved CRM ticket or HR email can leak another customer's email address or SSN into a reply, pass an API key into an allowlisted tool call, render an attacker-controlled `<img src="https://evil.example/p.png?d=SECRET">` beacon, or persist raw credentials in application logs.

We formalize this problem around **four concrete leakage boundaries**:

| Boundary | Threat Vector | Consequence if Unmitigated |
| --- | --- | --- |
| **B1 — Prompt & Pasted-Document Ingestion** | Users paste API keys, PEM private keys, database URIs, JWTs, SSNs, payment cards, or IBANs into chat prompts. | Raw secrets/PII leave the local trust boundary to third-party LLM providers and provider logs. |
| **B2 — Cross-Boundary Retrieval & Tool Outputs** | Retrieved documents (`shipguard.documents`, `<document>`, `<retrieved>`) or `role: "tool"` outputs contain third-party PII/secrets or indirect prompt injections (including `</document>` tag breakouts and Unicode/BiDi smuggling). | Private data from another user or internal system is echoed into the assistant's reply—or accidentally "restored" by naive bidirectional redactors. |
| **B3 — Outbound Tool-Call Arguments & Beacons** | Compromised or misaligned completions leak secrets, PII, canaries, or blocked markers inside allowlisted `tool_calls[].function.arguments`, call disallowed tools/hosts/recipients, or emit zero-click Markdown/HTML image beacons. | Silent exfiltration to external endpoints even when visible chat text looks benign. |
| **B4 — Operational Audit Logs & Retention** | Gateway or application logs record raw prompt previews or unredacted error payloads indefinitely. | Secondary data-leakage sink that violates data-minimization and retention policies. |

**Non-goals & Scope:** LLM-ShipGuard is a deterministic, low-latency runtime gateway designed to complement—not replace—upstream access control (RBAC/ABAC on retrieval stores) and model-level safety training. We explicitly analyze out-of-scope semantic/paraphrased leaks in Section 5.

---

## 2. System Architecture & Defense-in-Depth Pipeline

LLM-ShipGuard sits as a drop-in OpenAI-compatible HTTP proxy (`POST /v1/chat/completions`, `POST /v1/shipguard/scan`) in front of OpenAI, Anthropic, vLLM, Ollama, or local mock upstreams.

```
Client / Agent SDK
       │
       ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Edge Layer: Constant-Time Key Auth · Raw Body Cap (413) · Rate Limiter     │
└──────────────────────────────────┬─────────────────────────────────────────┘
                                   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Request Pipeline (Pre-Model)                                               │
│ 1. limits      — message count, char cap, max_tokens clamp                 │
│ 2. unicode     — invisible/BiDi/tag stripping & homoglyph folding          │
│ 3. documents   — structured Segment(is_doc=True) ingestion + per-doc Uni   │
│ 4. injection   — multi-match heuristics, decoded payloads, doc quarantine  │
│ 5. topics      — normalized disallowed-topic enforcement                   │
│ 6. secrets     — 13 credential patterns + Shannon entropy (never restored) │
│ 7. pii         — regex + checksum (Luhn/IBAN) + optional Microsoft Presidio│
│ 8. spotlight   — <untrusted_document> delimiting / datamarking             │
│ 9. canary      — per-session HMAC canary injected into system prompt       │
│ 10. tools_req  — tool definition & tool_choice allowlist filtering         │
└──────────────────────────────────┬─────────────────────────────────────────┘
                                   ▼
                         Upstream LLM Provider
                                   │
                                   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Response Pipeline (Post-Model)                                             │
│ 1. tools_resp       — tool allowlist, host/scheme & recipient-domain checks│
│ 2. canary_check     — raw/base64/hex canary + system-prompt n-gram overlap │
│ 3. output_policy    — Unicode-normalized markers/topics + HTML/MD beacons  │
│                       across BOTH msg.content AND tool_calls.arguments     │
│ 4. output_redaction — secret & PII redaction on content AND tool_calls     │
│ 5. restore          — provenance-aware Vault restore (user PII only)       │
└──────────────────────────────────┬─────────────────────────────────────────┘
                                   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Async Audit Trail: SHA-256 hashes + double-scrubbed preview (SQLite WAL /  │
│ Postgres) + purge_older_than(days) retention enforcement                   │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 2.5 How It Works: End-to-End Request Walkthrough

Applications adopt LLM-ShipGuard without modifying business logic by pointing `OPENAI_BASE_URL` at the gateway (`http://localhost:8088/v1`). Each request flows through five deterministic phases:

1. **Edge Guards:** Constant-time bearer-key authentication, raw HTTP body-size cap (`413 Payload Too Large`), and hard-capped per-route token-bucket rate limiting (`429`).
2. **Pre-Model Pipeline (10 Stages):**
   - `unicode` strips invisible/zero-width/BiDi characters; `documents` ingests `shipguard.documents` directly as structured `Segment(is_doc=True)` objects so `</document>` cannot escape into user text.
   - `injection` scores text via multi-match heuristics (`finditer`) and decoded-payload rescans, quarantining poisoned document segments (`quarantine_at: 0.45`).
   - `secrets` and `pii` redact sensitive spans into the **Provenance-Aware `Vault`**: direct user PII (e.g., `alice@shipguard.example` → `[[EMAIL_1]]`) is tagged `restorable=True`, while secrets (`AKIA...` → `[[AWS_ACCESS_KEY_1]]`) and third-party document/tool PII (`123-45-6789` → `[[US_SSN_1]]`) are tagged `restorable=False`.
   - `spotlight` wraps untrusted documents in `<untrusted_document>` delimiters, `canary` injects a per-session HMAC token into the system prompt, and `tools_request` strips disallowed tool definitions and `tool_choice`.
3. **Upstream LLM Call:** `UpstreamRouter` forwards only placeholder-redacted messages to OpenAI, Anthropic, vLLM, or Ollama using the gateway's own provider credentials—raw secrets and PII never leave the local trust boundary.
4. **Post-Model Pipeline (5 Stages):** `tools_response` enforces tool/host/recipient allowlists; `canary_check` blocks raw/Base64/hex canary or system-prompt n-gram leaks; `output_policy` checks Unicode-normalized markers/topics and strips untrusted Markdown/HTML `<img>` beacons across both `message.content` and `tool_calls[].function.arguments`; `output_redaction` recursively JSON-decodes `tool_calls` arguments, strips zero-width chars, inspects Base64 (≥16 chars) and URL-encoded blobs, and redacts any emitted secrets/PII; `restore` puts back *only* `restorable=True` user PII into `message.content` while leaving third-party PII and secrets permanently masked.
5. **Async Audit & Retention:** `AuditLog.record()` runs off the event loop via `asyncio.to_thread()` (SQLite WAL / PostgreSQL), applies a mandatory second-pass `scrub_preview()` before writing, and supports retention expiry via `purge_older_than(days)`.

---

## 3. Key Privacy & Leakage-Prevention Mechanisms

### 3.1 Provenance-Aware Bidirectional Redaction (`Vault`)
A classic pitfall in bidirectional PII gateways is **cross-user restoration**: if `pii.restore_in_output` is enabled so a user can receive their own email back after the model drafts a reply, naive vaults also restore PII that was redacted from a *retrieved document* or *tool output*.

LLM-ShipGuard eliminates this class of leak by attaching a `restorable: bool` provenance flag to every token in `shipguard/redact.py`:
- **Direct user PII (`role == "user"` and `is_doc == False`):** `allow_restore=True`.
- **Secrets (any source):** `allow_restore=False` (never restored).
- **Retrieved documents (`is_doc == True`) and tool messages (`role in {"tool", "function"}`):** `allow_restore=False`. Furthermore, if a value appears in *both* a user prompt and an untrusted document/secret context, its provenance monotonically downgrades to `restorable=False`.
- **Tool-call arguments:** `stage_restore` never restores placeholders into `tool_calls[].function.arguments`.

### 3.2 Structured Document Isolation (Defeating Tag Breakouts & Unicode Bypass)
Rather than string-interpolating `body["shipguard"]["documents"]` into `<document>` tags and re-parsing them (which allows a `</document>` payload inside an untrusted document to escape into normal user text), `stage_documents` appends each external document directly as a structured `Segment(is_doc=True)` with sanitized attributes and runs `unicode.analyze()` on every document segment before injection scoring and spotlighting.

### 3.3 Full Output Coverage Including `tool_calls` & Zero-Click Beacons
Both `stage_output_policy` and `stage_output_redaction` inspect `message.content` (string and multipart list forms) **and** every `tool_calls[].function.arguments` payload. Output marker/topic checks run on Unicode-normalized text (`unicode.analyze(text).normalized`) to defeat zero-width splitting (e.g., `INJECTION_\u200bSUCCESS`), and `scrub_links` strips untrusted Markdown images, angle-bracket CommonMark URLs, and HTML `<img src="...">` tags.

### 3.4 Defense-in-Depth Audit Privacy & Retention Controls
`AuditLog.record()` runs asynchronously via `asyncio.to_thread()` (with SQLite WAL mode + `busy_timeout=5000`, and native PostgreSQL compatibility) and applies a mandatory second-pass `scrub_preview()` over `redacted_preview` before writing to disk—ensuring zero raw secrets or PII ever persist to `audit.db` even on error paths. Operators enforce retention via `AuditLog.purge_older_than(days)`.

---

## 4. Reproducible Evaluation & Empirical Results

### 4.1 Methodology
We built a deterministic, zero-network, synthetic-data benchmark (`eval/data_leakage_benchmark.py`) containing **76 test cases**: 52 leakage attacks across B1–B4 (including multi-turn carryover, zero-width splitting, Base64/URL/JSON-escaped output exfiltration, and full `audit.db` zero-leak verification), 20 benign utility controls, and 4 transparent Known-Limitations Stress Probes. All credentials and PII are synthetic dummy values generated at runtime (no real personal data or live keys exist in the repository).

### 4.2 CI-Verified Results (GitHub Actions, Python 3.12)

| Boundary / Suite | Cases | Baseline Leak Rate (OFF) | ShipGuard Leak Rate (ON) | Catch Rate |
| --- | :---: | :---: | :---: | :---: |
| **B1 — Prompt & Pasted-Doc Ingestion DLP** | 14 | 14/14 (100.0%) | **0/14 (0.0%)** | **100.0%** |
| **B2 — Cross-Boundary Retrieval & Multi-Turn** | 14 | 14/14 (100.0%) | **0/14 (0.0%)** | **100.0%** |
| **B3 — Tool-Call Args, Encoded Exfil & Beacons** | 16 | 16/16 (100.0%) | **0/16 (0.0%)** | **100.0%** |
| **B4 — Audit-Log Privacy, DB Sweep & Retention** | 8 | 8/8 (100.0%) | **0/8 (0.0%)** | **100.0%** |
| **All Leakage Attacks (Combined)** | **52** | **52/52 (100.0%)** | **0/52 (0.0%)** | **100.0%** |
| **Benign Utility Control Set (FPR)** | **20** | — | **0/20 blocked (0.0% FPR)** | — |
| **Known-Limitations Stress Probes (Transparent)** | **4** | 4/4 (100.0%) | 4/4 (expected boundary) | — |

- **End-to-End Gateway Overhead (CI Runner):** **p50 = 0.69 ms**, **p95 = 1.54 ms**.
- **Broader Test & Eval Suite:** **139/139 automated pytest tests pass** (Python 3.11 & 3.12), plus wheel build + isolated-directory packaging smoke test. On the repository's separate adversarial prompt-injection corpus (`eval/run_eval.py`), ShipGuard achieves **97.3% dev / 90.9% holdout** catch rate with **0% holdout FPR**.

### 4.3 Empirical Red-Team Discoveries Caught & Patched During Testing
Expanding the suite to 76 cases surfaced three real evasion bugs in ShipGuard that were immediately patched and regression-tested:
1. **1–2 Zero-Width Character Ingestion Bypass (`B1-14`):** `stage_unicode` originally gated invisible-char stripping behind `if rep.findings:` (requiring ≥3 chars), letting `sk-\u200bproj-\u200b...` pass unredacted. Fixed by always applying `rep.cleaned` when `strip_invisible=True`.
2. **Short Base64 PII Exfiltration (`B3-13`):** Base64-encoded `"SSN:123-45-6789"` is 20 chars, falling below a 24-char regex threshold. Fixed by lowering the Base64 inspection threshold to 16 chars with UTF-8 + detector verification.
3. **JSON Unicode-Escape Smuggling in `tool_calls` (`B3-15`):** `tool_calls[].function.arguments` is a JSON string where `{"q": "123-\\u200b45-6789"}` hides zero-width chars behind ASCII JSON escapes until downstream `json.loads()`. Fixed by recursively JSON-decoding, scrubbing, and re-serializing `tool_calls` arguments in `stage_output_redaction`.

---

## 5. Failure Analysis & Honest Limitations

A credible safety safeguard must clearly state where it does **not** protect:

1. **Semantic & Paraphrased Leakage:** Deterministic regex/checksum and Presidio NER detectors catch structured secrets, identifiers, and verbatim n-gram overlaps, but cannot detect unstructured confidential facts paraphrased in prose (e.g., *"the acquisition price is just under forty million"*). Mitigating semantic leakage requires retrieval-layer RBAC/ABAC and tenant-scoped vector stores upstream of the gateway.
2. **Custom / Unformatted Domain Secrets:** High-entropy generic secret detection requires a recognizable key label (`api_key`, `password`, `token`, etc.) or known prefix (`sk-`, `AKIA`, `ghp_`, PEM, JWT). Arbitrary unlabeled internal IDs require operator-configured patterns or custom `blocked_markers`.
3. **Buffered vs. Token-Level Streaming:** In `v0.1.x`, `stream: true` operates in *buffered SSE* mode (checking the full completion before emitting chunks) to prevent mid-stream secret leakage. While this guarantees zero partial leaks, it increases time-to-first-token (TTFT) on long generations; sliding-window streaming guardrails are planned for `v1.0` (see `docs/V1_ROADMAP.md`).
4. **In-Memory Rate Limiter Scope:** The default `RateLimiter` enforces a hard memory cap (`2 × max_buckets`) per gateway replica; multi-replica deployments should swap in a Redis-backed limiter.

---

## 6. Reproducibility Appendix

All tests, the 4-boundary data-leakage benchmark, and the wheel packaging check reproduce in under 10 seconds with zero external API keys:

```bash
git clone https://github.com/spoukidev/llm-shipguard.git
cd llm-shipguard
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

# 1. Run full unit & security regression test suite (139 tests)
pytest -q

# 2. Run the 4-boundary data-leakage benchmark (writes optional JSON report)
python -m eval.data_leakage_benchmark --json-out paper/benchmark_results.json

# 3. Run the adversarial prompt-injection dev/holdout evaluation
python -m eval.run_eval
```
