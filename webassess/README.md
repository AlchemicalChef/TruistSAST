# webassess — agentic web application security assessment

Sibling of the SAST toolkit, for **dynamic** assessment of a *running* web app: deterministic DAST
scanners (OWASP ZAP + Nuclei) for breadth, LLM hunters to verify and find context-aware bugs
(IDOR/BOLA, injection, XSS, SSRF, auth/session, misconfig), and a **read-only exploit oracle** that
confirms impact with a live request — the dynamic analog of the SAST sanitizer oracle. It reuses the
SAST Bedrock engine, schema/diagnostics/improvement patterns, and gate.

> ⚠️ **This sends live HTTP at an application.** Point it only at apps you are authorized to assess.
> Authorization and scope are enforced in code (`scope.py`) — the run refuses to start otherwise.

## The safety model (read this first)
Every request the toolkit makes — including ones the LLM decides to send — goes through
`GuardedHTTPClient`, which consults `scope.yml`:
- **Authorization gate** — refuses to run unless `authorized: true`, an `authorization_ref` is set,
  and at least one in-scope target exists.
- **Host allowlist + out-of-scope path globs** — out-of-scope requests are refused *before* sending.
- **safe_mode (default)** — blocks destructive verbs (DELETE); the exploit oracle confirms read-only.
- **Budgets** — per-run request cap, wall-clock cap, and rate limit.
- **Redaction** — `Authorization`/`Cookie`/etc. are stripped from all recorded evidence.

The LLM agents get exactly one network tool, `http_request`, backed by that guarded client — so even
an autonomous hunter cannot leave scope.

## Run
```bash
# 1. Authorize a target (edit webassess/scope.yml: authorized: true, authorization_ref, targets:[...])
#    or, in CI, set protected vars WEBASSESS_AUTHORIZED=1 and WEBASSESS_TARGET=https://staging…
# 2. Assess (needs AWS creds for Bedrock; safe_mode read-only by default):
AWS_REGION=us-east-1 python3 webassess/assess.py
# Offline wiring smoke (no network, no Bedrock):
WEBASSESS_OFFLINE=1 python3 webassess/assess.py
# Tests (hermetic — no target, no Bedrock):
pytest webassess/tests -q
```

In GitLab it's the **`webassess:assess`** job (stage `assess`) — runs on a **schedule** or
**manually**, never per-MR, against a deployed staging URL. Exits non-zero on a confirmed
high/critical finding.

## Output
`reports/webassess-summary.json` (validates `webassess/schema/webassess-summary.schema.json`) — per
finding: `source`, `owasp`, `cwe`, `category`, `severity`, `status`, `location{url,method,param}`,
redacted `evidence`, `verdict`, and the dynamic `oracle{validated, method, signal}`. Plus
`diagnostics` (operational issues) and `improvements` (where the agents/scanners fell short).

## Phasing
- **Phase 1 (here):** scope/safety core · ZAP+Nuclei breadth · LLM verify (with read-only
  `http_request`) · model-diverse panel · read-only exploit oracle · gate · reports.
- **Phase 2:** autonomous crawl + OpenAPI/GraphQL spec-driven coverage; browser/DOM tool (Playwright)
  for DOM-XSS; authenticated multi-role testing (BOLA across roles).
- **Phase 3:** stateful exploit chaining; cross-run baseline/waivers; richer reporting.

## Shared engine
`assess.py` and `sast/triage.py` both import the shared **`engine.py`** (repo root) — the
domain-agnostic Bedrock machinery (tool-use loop, retry/backoff, response cache, JSON extraction,
diagnostics). webassess does **not** depend on `sast/`; the only shared code is `engine.py`.
