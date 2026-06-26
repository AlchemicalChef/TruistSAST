# Bedrock-backed agentic SAST pipeline for GitLab CI/CD

An AI-augmented Static Application Security Testing toolkit. Proven deterministic scanners run for
breadth and recall; **Claude (via Amazon Bedrock), driven by a self-contained Python engine
(`sast/triage.py`) that calls Bedrock directly — no Claude Code CLI**, triages the results —
confirming real issues, suppressing false
positives *with a recorded reason*, explaining impact, assigning severity/CWE, deduping, and adding
context-aware findings from the diff. Output is **SARIF 2.1.0** plus a **structured JSON summary**
designed for a downstream agent to consume.

> **Setting it up?** See **[`INSTALL.md`](INSTALL.md)** for the ~30-minute quick start (image, OIDC,
> CI variables, merge checks). This README is the architecture/reference.

Scope: **C/C++, Python, JavaScript/TypeScript**. Covers secrets, memory leaks, buffer overflows,
injection, weak crypto, insecure deserialization, path traversal, dependency CVEs, and IaC
misconfig.

## Architecture

```
GitLab pipeline (MR diff  |  scheduled full scan)
  │
  ├─ stage: scan    sast/orchestrate.py → run scanners → per-tool SARIF
  │                 sast/merge_sarif.py → reports/merged.sarif + normalized-findings.json
  │
  ├─ stage: triage  ci/bedrock-auth.sh (GitLab OIDC → AWS role)
  │                 python sast/triage.py → Bedrock tool-use loop, orchestrates the cascade:
  │                   0. baseline            carry prior verdicts + waivers; only NEW findings triaged
  │                   1. prescreen (Sonnet)  cheap 0-1 score → escalate top slice
  │                   2. semantic (Opus)     read the diff → net-new findings scanners missed
  │                   3. verify (Opus)       vuln / memory-safety / secret adversarial verdicts
  │                   4. panel (Sonnet)      model-diverse 2nd vote on high-severity → agreement
  │                   5. oracle (Opus)       build w/ ASan/UBSan, trigger → oracle-proven
  │                   6. variants (Opus)     confirmed bug → Semgrep rule → sweep repo for siblings
  │                   7. synthesis (Python)  → SARIF + sast-summary.json + sast-report.md
  │
  └─ stage: gate    sast/gate.py → validate vs schema, fail on confirmed high/critical
                                   (or oracle-only), post MR comment
```

### The scanner layer (deterministic)

| Concern | Tool |
|---|---|
| Secrets | **Gitleaks** |
| Multi-language SAST | **Semgrep** (`p/security-audit`, `p/secrets`, `p/owasp-top-ten`, per-language rules) |
| C/C++ memory leaks, buffer overflows, UAF, uninit | **cppcheck**, **clang-tidy** (`clang-analyzer-*`,`bugprone-*`,`cert-*`), **flawfinder** |
| Python SAST | **Bandit** |
| Dependency CVEs + IaC misconfig | **Trivy** |

Every tool is normalized to SARIF 2.1.0. A scanner that's disabled, missing, errors, or has no
in-scope files is recorded with an explicit status in `reports/scan-meta.json` — nothing is
silently skipped.

### The AI layer (`sast/triage.py` → Bedrock direct)

A single self-contained Python program drives Amazon Bedrock through a **tool-use loop** (the model
can `read_file` / `grep` / `list_dir` the code during analysis, and — for the oracle — `write_file`
a PoC and `run` the compiler). There is **no Claude Code CLI and no `.claude/` directory**; the
control flow is explicit Python, the LLM is called at specific points.

- **Roles** (system prompts in `sast/prompts/`): `prescreener` (Sonnet, cheap pre-score),
  `semantic_analyzer` (finds what scanners miss), `vuln_triager` / `memory_safety_auditor` /
  `secret_validator` (adversarial per-finding verdicts), `second_opinion` (Sonnet, model-diverse
  panel vote), `pov_validator` (deterministic-oracle proof), and the opt-in **patch chain**
  `root_cause_analyzer` → `patch_generator` → `patch_validator` (LLM-as-Judge). Synthesis (statuses,
  confidence, SARIF + JSON + markdown) is **pure Python** — deterministic, no LLM call.
- Tools are sandboxed: every path is confined to the repo root; `run` (compile/execute) is granted
  only to the oracle step and bounded by a timeout, inside the ephemeral egress-restricted container.
- Every suppression carries a reason. A scanner `high`/`critical` the LLM judges a false positive —
  or a high-severity finding where the two models disagree — becomes **`needs_review`** (kept for a
  human), never silently dropped.

### Research-driven design (DARPA AIxCC + vendor writeups)

The triage pipeline mirrors the techniques the AIxCC finalists and leading firms published:

- **LLM proposes, a deterministic oracle disposes** — high-severity findings in a buildable target
  are confirmed by a real ASan/UBSan trip or crash (`pov-validator`), not by LLM assertion alone
  (Buttercup, ATLANTIS, Project Zero "Big Sleep").
- **Cheap→expensive cascade** — a Sonnet pre-score escalates only the promising slice to the Opus
  agents, controlling cost and noise (Theori RoboDuck).
- **Explicit reachability** — every verdict carries a source→sink `reachability` block; the single
  biggest false-positive reducer cited across teams.
- **Multi-source agreement** — scanners are *candidates*; cross-tool corroboration plus a
  model-diverse second opinion drive a weighted `confidence_score`.
- **LLM static analysis** — `semantic-analyzer` finds logic/authz/SSRF bugs pattern scanners miss.
- **Confirmed vs. hypothesis** — verifiers must separate what they verified by reading code from what
  they inferred, and lower confidence on unverifiable assumptions (TrustedSec: "the workflow matters,
  not the prompt — separate confirmed behavior from hypotheses").

### Patch stage (opt-in: `patching.enabled`) — the AIxCC patch pipeline

For confirmed findings, propose a **minimal root-cause fix** as a unified diff, mirroring how the
winning AIxCC teams (ATLANTIS, Buttercup, RoboDuck, FuzzingBrain) structured patching:

- **RCA separated from synthesis** — `root_cause_analyzer` explains the underlying defect (not the
  crash symptom) and the invariants to preserve; `patch_generator` then writes the fix (the SoK found
  4 of the finalists treat these as distinct sub-problems).
- **Guarded against the dominant failure mode** — 38–46% of auto-validated AIxCC patches were still
  wrong because they *suppressed the symptom* (broad try/catch), fixed only the crashing path, or
  removed functionality. So every patch faces an adversarial **LLM-as-Judge** (`patch_validator`) plus
  a deterministic **only-source-modified** check (no editing tests/harness to pass), and a
  **reflect/retry** loop ("consider 3 hypotheses for why it failed") on rejection.
- **Advisory only** — patches are written to `reports/patches/<id>.diff` and recorded in the finding's
  `patch` object for human review; they are **never auto-applied** to the repo.

### Cross-run baseline, waivers & variant analysis

- **Baseline / suppression memory** (`sast/baseline.json`) — findings are matched across runs by a
  **line-insensitive fingerprint** (file + primary CWE/category + normalized code). A prior verdict
  is carried forward (no re-triage, no re-spend); only **newly-introduced** findings are sent to the
  LLM. Update it on the default branch / scheduled run with `--update-baseline` (or
  `SAST_UPDATE_BASELINE=1`); MR runs treat it read-only. The gate's `block_on: introduced` policy
  then fails an MR only for *new* findings, not pre-existing debt.
- **Waivers** (`sast/waivers.yml`) — auditable, **expiring** suppressions matched by fingerprint or
  rule+path, each requiring a reason + approver + expiry. A waived finding never blocks; an expired
  waiver re-opens the finding automatically.
- **Variant analysis** — when a finding is confirmed, the model writes a **Semgrep rule for the bug
  pattern**, sweeps the whole repo for siblings, and verifies each (Project Zero's "find one, sweep
  for siblings"). Generated rules land in `reports/generated-rules/`; siblings carry `variant_of`.
- **Symbolic-execution oracle (opt-in)** — for C/C++ memory-safety findings the cheaper oracle
  couldn't trigger (`static_only`), an **angr** tier does directed symbolic execution to *solve for*
  a triggering input. Off by default (heavy/slow; needs `pip install angr` in the image); capped per
  run; degrades back to `static_only` on state explosion/timeout. Adds `oracle.method: "symbolic"`.
- **Bedrock resilience** — exponential backoff + jitter on throttling/timeouts/5xx (a finding's
  terminal LLM failure degrades it to `deferred`, never aborts the run), plus a **content-addressed
  response cache** (`.sast-cache/`, persisted via the GitLab `cache:` stanza) so pipeline retries and
  unchanged code are free. Stale-safe: keyed on prompt + model + analyzed-file hash.

## Prerequisites

1. **Enable Claude model access in Amazon Bedrock** for your region, and find the exact
   inference-profile id:
   ```bash
   aws bedrock list-inference-profiles --region us-east-1
   ```
   The pipeline uses **two model tiers** — Opus (deep verify / semantic analysis / oracle) and
   Sonnet (pre-screen + panel) — so **enable both Claude Opus and Sonnet in Bedrock**. Set the exact
   inference-profile ids in `sast/config.yml` under `models:` (`primary` / `prescreen` /
   `second_opinion`), or override per-pipeline with the `SAST_PRIMARY_MODEL` /
   `SAST_PRESCREEN_MODEL` / `SAST_SECOND_OPINION_MODEL` env vars.
2. **IAM OIDC for GitLab → AWS** (keyless): create an IAM OIDC identity provider for your GitLab
   instance and a role whose trust policy allows it (audience must match the `id_tokens.aud` in
   `.gitlab-ci.yml`, default `sts.amazonaws.com`). Grant the role `bedrock:InvokeModel` and
   `bedrock:InvokeModelWithResponseStream` on the Claude model ARNs. Put the role ARN in the
   `AWS_ROLE_ARN` CI/CD variable. (Fallback: masked `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` CI
   variables instead of OIDC.)
3. **Build & push the CI image**, then set `SAST_IMAGE`:
   ```bash
   docker build -t <registry>/sast-toolkit:latest -f ci/Dockerfile .
   docker push  <registry>/sast-toolkit:latest
   ```
4. **CI/CD variables** (Settings → CI/CD → Variables): `SAST_IMAGE`, `AWS_ROLE_ARN`, and optionally
   `GITLAB_TOKEN` (a project access token so the gate can post the MR comment), `AWS_REGION`,
   the `SAST_*_MODEL` overrides, and `SAST_FAIL_ON`.
5. **Schedule the full scan**: Settings → CI/CD → Pipeline schedules → add e.g. nightly. MRs scan
   the diff automatically.

## The report contract (what a downstream agent consumes)

- **`reports/sast-summary.json`** — validates against `sast/schema/sast-summary.schema.json`
  (**v1.5.0** — the schema is the source of truth for the full shape). Scan metadata, `totals`
  (by severity / status / baseline, plus `oracle_validated` / `patches_proposed` / `patches_validated`),
  and per-finding `{id, fingerprint, tool, corroborating_tools, rule_id, cwe[], category, severity,
  status, baseline_status, variant_of, prescore, confidence_score, location,
  claude_verdict{is_true_positive, confidence, reasoning, remediation, exploitability, reachability,
  votes}, oracle{validated, method, signal, diagnostics, gaps},
  patch{status, root_cause, strategy, diff, validation, judge, attempts}, waiver}`.
  `status` ∈ `confirmed | suppressed | new | needs_review | deferred`;
  `baseline_status` ∈ `introduced | preexisting | waived`;
  `patch.status` ∈ `validated | proposed | rejected | not_attempted`.
- **`reports/sast-report.sarif`** — canonical SARIF 2.1.0, every scanner result enriched with the
  triage verdict; suppressed findings retained with a SARIF `suppressions` justification.
- **`reports/sast-report.md`** — human summary (incl. an operational-diagnostics section).
- **`sast-summary.json.diagnostics`** + **`reports/diagnostics.json`** — operational problems hit
  during the run (build/tool/parse/throttle failures), so a degraded result is distinguishable from
  a clean one. Not security findings.
- **`sast-summary.json.improvements`** + **`reports/improvements.json`** — where the agents/config
  fell short and concrete suggested fixes (target agent + gap + suggestion + evidence + priority).
  The self-improvement feedback loop.

A downstream agent should read `sast-summary.json` for decisions and `sast-report.sarif` for full
detail. `reports/sast-summary.json.gate` (added by the gate) says whether the pipeline blocked and
lists the blocking finding ids.

## Run locally

```bash
pip install pyyaml jsonschema "anthropic[bedrock]"   # plus the scanners you have (semgrep, bandit, cppcheck, …)
export SAST_REPO_ROOT="$PWD"

# 1) Scan the intentionally-vulnerable fixtures (temporarily un-exclude them):
#    edit sast/config.yml and remove the "sast/fixtures/**" exclude_paths line, then:
python3 sast/orchestrate.py --scope full
python3 sast/merge_sarif.py
cat reports/normalized-findings.json   # expect buffer-overflow, leak, eval, secret, etc.

# 2) Triage. With AWS creds + Bedrock access it runs the full cascade against Bedrock:
AWS_REGION=us-east-1 python3 sast/triage.py
#    No Bedrock handy? Smoke-test the plumbing offline (no LLM calls; findings -> deferred):
SAST_OFFLINE=1 python3 sast/triage.py

# 3) Gate:
python3 sast/gate.py   # exit 1 if confirmed high/critical
```

## Tuning

Everything lives in `sast/config.yml`: scanner toggles, Semgrep rulesets, `exclude_paths`,
`fail_on` severity, `block_on` (`all` vs `introduced`), `scanner_severity_floor`,
`max_triaged_findings` (cost guard — excess findings are reported `deferred`, not dropped), the
`baseline` and `variant_analysis` blocks, the `models:` block (Bedrock ids), the `bedrock:` block
(retry/backoff + response cache), and the opt-in `symbolic:` block (angr tier). `SAST_*` env vars
override at runtime.

## Testing & self-checks

A hermetic pytest suite (`sast/tests/`) covers the deterministic logic — baseline
fingerprinting/carry-forward/waivers, cross-tool clustering + severity normalization, status &
confidence mapping, schema validity, config/prompt presence, the gate's `block_on` policies, and a
full **offline end-to-end** (synthetic SARIF → merge → triage → gate). It needs **no Bedrock and no
scanners**, so it runs anywhere:

```bash
pip install pytest jsonschema pyyaml
pytest sast/tests -q
```

CI runs it first (`sast:selftest`, the `test` stage) so an engine regression fails the pipeline
before any scan. The schema version is read from the schema file by `triage.py` (single source of
truth) so the contract and the writer can't drift.

## Diagnostics — when something goes wrong

Operational problems are reported **separately from security findings** so you can iterate on the
harness. The oracle agents emit a structured `oracle.diagnostics` (e.g. `build_failed`,
`tool_missing`, `harness_compile_error`, `timeout`, `sink_not_found`, `angr_not_installed`); the
engine adds run-level entries for scanner errors, LLM calls that failed after retries, and
unparseable model responses. All of it lands in a top-level `diagnostics` array in
`sast-summary.json`, in `reports/diagnostics.json`, in a section of `sast-report.md`, and as a count
in the MR comment. An empty `diagnostics` means a `static_only` oracle result is a genuine
could-not-trigger — not a broken environment.

## Self-improvement — closing the loop on the agents

Beyond "what broke," the pipeline reports **where the agents themselves fell short and how to fix
them** — an `improvements` channel with three sources:

- **The oracle (`oracle.gaps`)** — the ground-truth check on the verifiers. When it can't reproduce
  a finding the triager *confirmed* (and nothing operational broke), it flags the verifier as likely
  over-confirming and suggests tightening its reachability bar; it also flags imprecise finding
  locations and scanner-missed sinks.
- **Deterministic engine signals** (`source: engine`, no LLM) — cross-finding patterns: oracle↔verifier
  disagreement, coverage gaps (confirmed bugs only the LLM caught → add a Semgrep rule),
  prescreen miscalibration, panel-disagreement rate, and clustered diagnostics (e.g. 3× `build_failed`
  → fix `build.command`).
- **An optional retrospective agent** (`source: review`, `improvement_review` in config) — one cheap
  call that consolidates the above into prioritized, concrete prompt/rule/config edits.

Output lands in `reports/improvements.json`, the `improvements` array of `sast-summary.json`, a
section of `sast-report.md`, and a count in the MR comment — each tagged with the `target` agent,
the `gap`, a `suggestion`, `evidence`, and `priority`. This is the feedback you iterate the prompts
and rules from.

## Tuning the AI pipeline

`sast/config.yml` now also controls the triage cascade:
- `prefilter` — the Sonnet pre-score gate (`keep_fraction`, `min_score`, `always_keep_severity`).
- `semantic_analysis` — the LLM diff-analysis pass (`max_changed_files`).
- `verification` — the model-diverse panel (`panel_min_severity`, `second_opinion_model`).
- `oracle` — sanitizer/PoV validation (`min_severity`, `require_for_block`, `timeout_seconds`) and
  the `build` block telling the `pov-validator` how to compile the target with sanitizers. Set
  `build.command` to your project's build (inject `-fsanitize=address,undefined`); leave it empty to
  use the single-file `language_build` fallback for self-contained PoCs.

Set `oracle.require_for_block: true` to make the gate block **only** on findings proven by a real
crash/sanitizer trip (highest precision); the default blocks on confirmed high/critical and keeps
oracle proof as a confidence signal.

## Caveat: static vs dynamic memory safety

The `pov-validator` adds **dynamic** ASan/UBSan/LeakSanitizer validation for buildable targets, which
closes much of this gap. For findings it can't reproduce (no build, or an imperfect PoC) the status
falls back to the LLM verdict, and broader assurance still benefits from a dedicated test stage:

```bash
cc -fsanitize=address,undefined -g your_code.c -o t && ./t   # ASan + UBSan
valgrind --leak-check=full ./t                               # leak detection
```

This is out of SAST scope but is the recommended next layer; the toolkit flags it in every report.

## Reusing across repos

Either copy `sast/` + `ci/` + `.gitlab-ci.yml` into each repo, or publish `.gitlab-ci.yml` as a
template and `include:` it (keeping `sast/` + `ci/` vendored). The scanner job can later be split
into a parallel matrix per scanner if scan time becomes a concern.

## Sandboxing note

`sast/triage.py` runs as a non-root user in the ephemeral, egress-restricted CI container. Its
Bedrock tool-use loop is constrained in code: file tools (`read_file`/`grep`/`list_dir`) resolve and
confine every path to the repo root; `write_file` is restricted to `reports/pov/`; and the `run`
(compile/execute) tool is granted **only** to the oracle step and bounded by `oracle.timeout_seconds`.
The model never gets an unconstrained shell.
