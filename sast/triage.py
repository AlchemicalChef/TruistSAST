#!/usr/bin/env python3
"""Stage 2: AI triage of the merged SAST findings — calls Amazon Bedrock DIRECTLY.

No Claude Code dependency. This is a self-contained CI program: it reads the deterministic
scanners' normalized output, drives Bedrock (Claude) through a tool-use loop so the model can
read/grep the code and (for the oracle) compile-and-run, then writes the report artifacts.

Pipeline (mirrors the AIxCC winners — deterministic control flow, LLM at specific points):
  prescreen (Sonnet) -> semantic analysis (Opus) -> per-finding verify (Opus, tool loop)
  -> model-diverse panel (Sonnet) -> deterministic-oracle validation (Opus, run tool)
  -> synthesis (pure Python: statuses, confidence, SARIF + JSON summary + markdown)

Run:  python sast/triage.py        (reads reports/normalized-findings.json, writes reports/*)
Env:  AWS_REGION + AWS creds (OIDC web-identity in CI). SAST_OFFLINE=1 skips all LLM calls
      (every escalated finding -> needs_review/deferred) for a no-Bedrock smoke test.
Deps: anthropic (Bedrock client), pyyaml, jsonschema.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

from baseline import apply_baseline, fingerprint, load_baseline, load_waivers, update_baseline

REPO_ROOT = Path(os.environ.get("SAST_REPO_ROOT", ".")).resolve()
SAST_DIR = Path(__file__).parent
PROMPTS = SAST_DIR / "prompts"
SCHEMA = SAST_DIR / "schema" / "sast-summary.schema.json"
CONFIG = SAST_DIR / "config.yml"
R = REPO_ROOT / "reports"

ORDER = ["info", "low", "medium", "high", "critical"]
OFFLINE = os.environ.get("SAST_OFFLINE") == "1"
RUNNABLE_CATEGORIES = {"memory_safety", "injection", "deserialization"}
C_CPP_EXT = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"}

# Module state configured in main(): Bedrock resilience + content-addressed LLM cache.
_BEDROCK_CFG: dict = {}
_CACHE: dict = {}
_CACHE_PATH = None

# Operational diagnostics (NOT security findings) — surfaced so we can iterate on the harness.
_DIAG: list = []


def record_diag(stage, dtype, detail, finding_id=None):
    _DIAG.append({"stage": stage, "type": dtype, "detail": str(detail)[:500], "finding_id": finding_id})


# --------------------------------------------------------------------------- #
# Bedrock client + tool-use loop
# --------------------------------------------------------------------------- #
def make_client():
    if OFFLINE:
        return None
    from anthropic import AnthropicBedrock  # bedrock-runtime InvokeModel path
    return AnthropicBedrock(aws_region=os.environ.get("AWS_REGION", "us-east-1"),
                            max_retries=_BEDROCK_CFG.get("max_retries", 4))


def cache_load(path):
    global _CACHE, _CACHE_PATH
    _CACHE_PATH = path
    if path and Path(path).exists():
        try:
            _CACHE = json.loads(Path(path).read_text())
        except (json.JSONDecodeError, OSError):
            _CACHE = {}


def cache_save():
    if _CACHE_PATH:
        p = Path(_CACHE_PATH)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(_CACHE))


def _file_hash(f):
    """Content hash of a finding's file — salts the cache key so a code edit misses the cache."""
    try:
        return hashlib.sha256((REPO_ROOT / f.get("location", {}).get("file", "")).read_bytes()).hexdigest()[:16]
    except OSError:
        return ""


def _create_with_retry(client, kwargs):
    """messages.create with exponential backoff + jitter on throttling/timeout/5xx."""
    import random
    import time

    import anthropic
    retryable = (anthropic.RateLimitError, anthropic.APIConnectionError,
                 anthropic.APITimeoutError, anthropic.InternalServerError)
    n = _BEDROCK_CFG.get("max_retries", 4)
    base = _BEDROCK_CFG.get("base_delay", 2.0)
    mx = _BEDROCK_CFG.get("max_delay", 30.0)
    for attempt in range(n + 1):
        try:
            return client.messages.create(**kwargs)
        except retryable:
            if attempt == n:
                raise
        except anthropic.APIStatusError as e:
            if attempt == n or getattr(e, "status_code", 0) not in (408, 409, 429, 500, 502, 503, 504, 529):
                raise
        time.sleep(min(mx, base * (2 ** attempt)) + random.uniform(0, 1))


def _block_to_dict(b):
    if b.type == "text":
        return {"type": "text", "text": b.text}
    if b.type == "tool_use":
        return {"type": "tool_use", "id": b.id, "name": b.name, "input": b.input}
    return None  # ignore thinking / other block types


def run_agent(client, model, system, user, tools, tool_impls, max_tokens=8000, max_iters=14, cache_salt="", label=""):
    """Manual tool-use loop with content-addressed caching + retry. Returns the model's final text
    (which carries a ```json block). A terminal Bedrock failure degrades to '' (the finding becomes
    deferred) — it never aborts the whole run."""
    if client is None:  # offline smoke test
        return ""
    key = None
    if _CACHE_PATH:
        key = hashlib.sha256(f"{system}|{model}|{user}|{cache_salt}".encode()).hexdigest()
        if key in _CACHE:
            return _CACHE[key]
    messages = [{"role": "user", "content": user}]
    final = ""
    try:
        for _ in range(max_iters):
            kwargs = {"model": model, "max_tokens": max_tokens, "system": system, "messages": messages}
            if tools:  # omit entirely when empty — some endpoints reject tools=[]
                kwargs["tools"] = tools
            resp = _create_with_retry(client, kwargs)
            final = "".join(b.text for b in resp.content if b.type == "text")
            if resp.stop_reason != "tool_use":
                break
            messages.append({"role": "assistant",
                             "content": [d for b in resp.content if (d := _block_to_dict(b))]})
            results = []
            for b in resp.content:
                if b.type == "tool_use":
                    try:
                        out = tool_impls[b.name](**(b.input or {}))
                        err = False
                    except Exception as exc:  # surface tool errors to the model, don't crash
                        out, err = f"tool error: {exc}", True
                    results.append({"type": "tool_result", "tool_use_id": b.id,
                                    "content": str(out)[:20000], "is_error": err})
            messages.append({"role": "user", "content": results})
    except Exception as exc:  # retries exhausted / unexpected — degrade this one finding
        print(f"[triage] agent call failed after retries: {exc}", file=sys.stderr)
        record_diag("llm", "agent_call_failed", f"{type(exc).__name__}: {exc}", label or None)
        return ""
    if key is not None:
        _CACHE[key] = final
    return final


def extract_json(text):
    """Pull the first fenced ```json block (or a bare top-level object/array) from model output."""
    if not text:
        return None
    m = re.search(r"```json\s*(.*?)```", text, re.S)
    blob = m.group(1) if m else text
    # try the fenced/whole blob, then a greedy object, then a greedy array
    for candidate in (blob, *re.findall(r"(\{.*\}|\[.*\])", blob, re.S)):
        try:
            return json.loads(candidate)
        except (json.JSONDecodeError, TypeError):
            continue
    return None


def _parse(txt, stage, fid=None):
    """extract_json, but record a diagnostic when the model responded with unparseable output."""
    v = extract_json(txt)
    if v is None and txt:
        record_diag(stage, "unparseable_response", "model did not return valid JSON", fid)
    return v


# --------------------------------------------------------------------------- #
# Sandboxed tools (the harness side of the loop). All paths confined to REPO_ROOT.
# --------------------------------------------------------------------------- #
def _safe(path: str) -> Path:
    p = (REPO_ROOT / path).resolve()
    if not str(p).startswith(str(REPO_ROOT)):
        raise ValueError(f"path escapes repo root: {path}")
    return p


def tool_read_file(path, start_line=None, end_line=None):
    p = _safe(path)
    lines = p.read_text(errors="replace").splitlines()
    s = max(1, int(start_line)) if start_line else 1
    e = min(len(lines), int(end_line)) if end_line else min(len(lines), s + 399)
    return "\n".join(f"{i+1}\t{lines[i]}" for i in range(s - 1, e))


def tool_grep(pattern, path="."):
    target = _safe(path)
    try:
        cp = subprocess.run(["rg", "-n", "--no-heading", "-S", pattern, str(target)],
                            capture_output=True, text=True, timeout=30)
        out = cp.stdout
    except (FileNotFoundError, subprocess.SubprocessError):
        rx = re.compile(pattern)
        out = ""
        base = target if target.is_dir() else target.parent
        for f in base.rglob("*"):
            if f.is_file():
                try:
                    for i, ln in enumerate(f.read_text(errors="replace").splitlines(), 1):
                        if rx.search(ln):
                            out += f"{f.relative_to(REPO_ROOT)}:{i}:{ln}\n"
                except OSError:
                    pass
    return "\n".join(out.splitlines()[:200]) or "(no matches)"


def tool_list_dir(path="."):
    p = _safe(path)
    return "\n".join(sorted(c.name + ("/" if c.is_dir() else "") for c in p.iterdir()))


def tool_write_file(path, content):
    p = _safe(path)
    if not str(p).startswith(str(R / "pov")):
        raise ValueError("write confined to reports/pov/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
    return f"wrote {path} ({len(content)} bytes)"


def tool_run(command, timeout=120):
    """For the oracle only. Runs in the ephemeral CI container; bounded by timeout."""
    cp = subprocess.run(command, shell=True, cwd=REPO_ROOT, capture_output=True,
                        text=True, timeout=int(timeout))
    tail = (cp.stdout + "\n" + cp.stderr)[-8000:]
    return f"exit_code={cp.returncode}\n{tail}"


READ_TOOLS = [
    {"name": "read_file", "description": "Read a file (optionally a line range) from the repo.",
     "input_schema": {"type": "object", "properties": {
         "path": {"type": "string"}, "start_line": {"type": "integer"},
         "end_line": {"type": "integer"}}, "required": ["path"]}},
    {"name": "grep", "description": "Regex search across the repo (or a path).",
     "input_schema": {"type": "object", "properties": {
         "pattern": {"type": "string"}, "path": {"type": "string"}}, "required": ["pattern"]}},
    {"name": "list_dir", "description": "List a directory in the repo.",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}},
]
ORACLE_TOOLS = READ_TOOLS + [
    {"name": "write_file", "description": "Write a PoC file under reports/pov/.",
     "input_schema": {"type": "object", "properties": {
         "path": {"type": "string"}, "content": {"type": "string"}},
         "required": ["path", "content"]}},
    {"name": "run", "description": "Compile/run a command in the container (bounded by timeout).",
     "input_schema": {"type": "object", "properties": {
         "command": {"type": "string"}, "timeout": {"type": "integer"}},
         "required": ["command"]}},
]
READ_IMPLS = {"read_file": tool_read_file, "grep": tool_grep, "list_dir": tool_list_dir}
ORACLE_IMPLS = {**READ_IMPLS, "write_file": tool_write_file, "run": tool_run}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def load_prompt(name: str) -> str:
    return (PROMPTS / f"{name}.md").read_text()


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sev_idx(s):
    return ORDER.index(s) if s in ORDER else 1


def cluster_key(file, line, cwe, category):
    return f"{file}|{line}|{cwe[0] if cwe else category}"


def stable_id(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:16]


def models(cfg):
    m = cfg.get("models", {})
    primary = os.environ.get("SAST_PRIMARY_MODEL") or m.get("primary", "us.anthropic.claude-opus-4-8")
    prescreen = os.environ.get("SAST_PRESCREEN_MODEL") or m.get("prescreen", "us.anthropic.claude-sonnet-4-6")
    second = os.environ.get("SAST_SECOND_OPINION_MODEL") or m.get("second_opinion", "us.anthropic.claude-sonnet-4-6")
    return primary, prescreen, second


def finding_brief(f):
    """The compact view handed to an agent for one finding."""
    return json.dumps({k: f[k] for k in ("id", "tool", "corroborating_tools", "rule_id",
                                         "cwe", "category", "severity", "location", "message")},
                      indent=2)


def verifier_claim(f):
    """The prior verifier's confirmed claim, handed to the ORACLE so it checks that SPECIFIC path
    (not just re-derives reachability) and can name the exact step the verifier got wrong."""
    v = f.get("claude_verdict") or {}
    if not v:
        return ""
    return ("\n\nThe verifier marked this a TRUE POSITIVE. Check its SPECIFIC claim below — if your "
            "oracle result contradicts it (cannot trigger / bounded by a check / sanitized / "
            "unreachable), add a `gaps` entry naming the exact step it got wrong:\n"
            + json.dumps({"reasoning": v.get("reasoning"), "reachability": v.get("reachability")}, indent=2))


# --------------------------------------------------------------------------- #
# Pipeline steps
# --------------------------------------------------------------------------- #
def prescreen(client, model, findings, cfg):
    pf = cfg.get("prefilter", {})
    if not pf.get("enabled", True) or not findings:
        return
    payload = [{k: f[k] for k in ("id", "tool", "corroborating_tools", "rule_id", "cwe",
                                  "category", "severity", "location", "message")} for f in findings]
    txt = run_agent(client, model, load_prompt("prescreener"),
                    "Score these findings:\n```json\n" + json.dumps(payload, indent=2) + "\n```",
                    [], {}, label="prescreen")
    scores = {s["id"]: s.get("prescore") for s in (_parse(txt, "prescreen") or []) if isinstance(s, dict) and "id" in s}
    for f in findings:
        f["prescore"] = scores.get(f["id"])


def select_escalation(findings, cfg):
    pf = cfg.get("prefilter", {})
    floor_sev = pf.get("always_keep_severity", "high")
    min_score = pf.get("min_score", 0.15)
    keep_frac = pf.get("keep_fraction", 0.5)
    budget = cfg.get("max_triaged_findings", 200)
    if not pf.get("enabled", True):
        return findings[:budget]
    ranked = sorted(findings, key=lambda f: (f.get("prescore") or 0), reverse=True)
    cap = min(budget, max(1, int(len(findings) * keep_frac)))
    escalate, seen = [], set()
    for f in ranked:
        keep = (sev_idx(f["severity"]) >= sev_idx(floor_sev)) or \
               ((f.get("prescore") or 0) >= min_score and len(escalate) < cap)
        if keep:
            escalate.append(f); seen.add(f["id"])
    return escalate


def semantic_analysis(client, model, cfg, base, head):
    sa = cfg.get("semantic_analysis", {})
    if not sa.get("enabled", True) or not base:
        return []
    try:
        diff = subprocess.run(["git", "diff", f"{base}...{head}"], cwd=REPO_ROOT,
                              capture_output=True, text=True, timeout=60).stdout[:120000]
    except subprocess.SubprocessError:
        return []
    if not diff.strip():
        return []
    txt = run_agent(client, model, load_prompt("semantic_analyzer"),
                    "Analyze this diff for vulnerabilities the scanners missed.\n\n" + diff,
                    READ_TOOLS, READ_IMPLS, max_tokens=12000, label="semantic")
    out = _parse(txt, "semantic") or []
    cands = []
    for c in out if isinstance(out, list) else []:
        loc = c.get("location", {})
        c["id"] = stable_id("claude", c.get("rule_id", "llm"), loc.get("file"), loc.get("start_line"))
        c["tool"] = "claude"
        c.setdefault("corroborating_tools", ["claude"])
        c.setdefault("prescore", 0.8)
        c.setdefault("confidence_score", None)
        c.setdefault("oracle", None)
        c["status"] = "new"
        cands.append(c)
    return cands


def verify_one(client, model, f):
    role = {"memory_safety": "memory_safety_auditor", "secret": "secret_validator"}.get(
        f["category"], "vuln_triager")
    txt = run_agent(client, model, load_prompt(role),
                    "Triage this finding. Read the code to establish reachability.\n\n" + finding_brief(f),
                    READ_TOOLS, READ_IMPLS, cache_salt=_file_hash(f), label=f["id"])
    v = _parse(txt, "verify", f["id"])
    return f["id"], (v if isinstance(v, dict) else None)


def second_opinion(client, model, f):
    txt = run_agent(client, model, load_prompt("second_opinion"),
                    "Independently verify (try to refute) this finding the primary confirmed.\n\n"
                    + finding_brief(f) + "\n\nPrimary reasoning: "
                    + (f.get("claude_verdict") or {}).get("reasoning", ""),
                    READ_TOOLS, READ_IMPLS, cache_salt=_file_hash(f), label=f["id"])
    v = _parse(txt, "panel", f["id"])
    return v if isinstance(v, dict) else None


def _semgrep_scan(rule_path: Path):
    """Run a generated Semgrep rule over the whole repo; return normalized finding dicts."""
    try:
        cp = subprocess.run(["semgrep", "scan", "--sarif", "--quiet", "--config", str(rule_path),
                             "--timeout", "120", str(REPO_ROOT)],
                            capture_output=True, text=True, timeout=300)
        doc = json.loads(cp.stdout)
    except (FileNotFoundError, OSError) as exc:  # semgrep binary missing → variant sweep unavailable
        record_diag("variant", "tool_missing", f"semgrep unavailable for variant sweep: {exc}")
        return []
    except (subprocess.SubprocessError, json.JSONDecodeError):
        return []
    lvl = {"error": "high", "warning": "medium", "note": "low"}
    out = []
    for run in doc.get("runs", []):
        for res in run.get("results", []):
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            file = loc.get("artifactLocation", {}).get("uri", "")
            line = loc.get("region", {}).get("startLine")
            cwe = [f"CWE-{m}" for m in re.findall(r"CWE-(\d+)", json.dumps(res))]
            f = {"id": stable_id("variant", res.get("ruleId"), file, line, ""),
                 "tool": "variant", "corroborating_tools": ["variant"],
                 "rule_id": res.get("ruleId", "variant"), "title": (res.get("message") or {}).get("text", "")[:200],
                 "cwe": cwe, "category": "memory_safety" if any("120" in c or "787" in c for c in cwe) else "other",
                 "severity": lvl.get(res.get("level", "warning"), "medium"),
                 "status": "needs_review", "prescore": 0.7, "confidence_score": None,
                 "baseline_status": "introduced", "variant_of": None, "waiver": None,
                 "location": {"file": file, "start_line": line, "end_line": loc.get("region", {}).get("endLine"),
                              "snippet": (loc.get("region", {}).get("snippet") or {}).get("text")},
                 "message": (res.get("message") or {}).get("text", ""),
                 "claude_verdict": None, "oracle": None}
            f["fingerprint"] = fingerprint(f)
            out.append(f)
    return out


def variant_analysis(client, primary, second_model, confirmed, known_fps, cfg):
    """For each confirmed seed finding, write a Semgrep rule for its pattern, sweep the repo for
    siblings, dedup, verify them. Returns verified variant findings."""
    vcfg = cfg.get("variant_analysis", {})
    if not vcfg.get("enabled", True) or OFFLINE:
        return []
    rules_dir = R / "generated-rules"
    seen = set(known_fps)
    variants, total = [], 0
    for seed in confirmed:
        if total >= vcfg.get("max_total", 60):
            break
        if sev_idx(seed["severity"]) < sev_idx(vcfg.get("min_severity", "high")):
            continue
        rule_yaml = run_agent(client, primary, load_prompt("variant_rule_writer"),
                              "Write a Semgrep rule for siblings of this confirmed finding.\n\n"
                              + finding_brief(seed), READ_TOOLS, READ_IMPLS, max_tokens=4000,
                              cache_salt=_file_hash(seed), label=seed["id"])
        m = re.search(r"```yaml\s*(.*?)```", rule_yaml or "", re.S)
        if not m:
            if rule_yaml:
                record_diag("variant", "no_rule_generated", "model returned no Semgrep rule", seed["id"])
            continue
        rules_dir.mkdir(parents=True, exist_ok=True)
        rule_path = rules_dir / f"{seed['id']}.yml"
        rule_path.write_text(m.group(1))
        per_seed = 0
        for cand in _semgrep_scan(rule_path):
            if cand["fingerprint"] in seen or per_seed >= vcfg.get("max_variants_per_finding", 20):
                continue
            seen.add(cand["fingerprint"])
            cand["variant_of"] = seed["id"]
            _, verdict = verify_one(client, primary, cand)
            cand["status"] = finalize_status(cand, verdict, None, cfg)
            variants.append(cand)
            per_seed += 1
            total += 1
        if not vcfg.get("keep_generated_rules", True):
            rule_path.unlink(missing_ok=True)
    return variants


def validate_oracle(client, model, f, cfg):
    txt = run_agent(client, model, load_prompt("pov_validator"),
                    "Prove or fail to prove this finding with a deterministic oracle. "
                    "Build with sanitizers and try to trigger it.\n\n" + finding_brief(f)
                    + "\n\nbuild config:\n" + json.dumps(cfg.get("build", {}), indent=2)
                    + verifier_claim(f),
                    ORACLE_TOOLS, ORACLE_IMPLS, max_tokens=12000,
                    max_iters=20, cache_salt=_file_hash(f), label=f["id"])
    v = _parse(txt, "oracle", f["id"])
    if isinstance(v, dict):
        for d in (v.get("diagnostics") or []):
            record_diag("oracle", d.get("type", "other"), d.get("detail", ""), f["id"])
        return v
    return None


def symbolic_validate(client, model, f, cfg):
    """OPT-IN angr tier: directed symbolic execution to solve for a triggering input when the
    cheaper oracle came back static_only. C/C++ memory-safety only; degrades to None on failure."""
    scfg = cfg.get("symbolic", {})
    txt = run_agent(client, model, load_prompt("symbolic_validator"),
                    "The standard oracle could NOT trigger this finding. Use angr (directed symbolic "
                    f"execution) to solve for an input that reaches/triggers its sink. Time budget: "
                    f"{scfg.get('timeout_seconds', 600)}s.\n\nbuild config:\n"
                    + json.dumps(cfg.get("build", {}), indent=2) + "\n\nFinding:\n" + finding_brief(f)
                    + verifier_claim(f),
                    ORACLE_TOOLS, ORACLE_IMPLS, max_tokens=14000, max_iters=26,
                    cache_salt=_file_hash(f), label=f["id"])
    v = _parse(txt, "symbolic", f["id"])
    if isinstance(v, dict):
        for d in (v.get("diagnostics") or []):
            record_diag("symbolic", d.get("type", "other"), d.get("detail", ""), f["id"])
        return v
    return None


# --------------------------------------------------------------------------- #
# Self-improvement: where did the agents/config fall short, and how to fix it.
# --------------------------------------------------------------------------- #
ROLE_FOR_CATEGORY = {"memory_safety": "memory_safety_auditor", "secret": "secret_validator"}


def _diag_fix(dtype):
    return {
        "build_failed": "Fix `build.command` in config.yml — the project build is erroring.",
        "tool_missing": "Install the missing binary in ci/Dockerfile (a scanner/compiler is absent).",
        "harness_compile_error": "PoC harness wouldn't compile — refine pov_validator guidance or build.language_build.",
        "unparseable_response": "Models returned unparseable output repeatedly — tighten the 'output only JSON' instruction in the affected prompt(s).",
        "agent_call_failed": "Bedrock calls failed after retries — check throttling or raise bedrock.max_retries.",
        "scanner_error": "A scanner errored — check its version/flags in orchestrate.py.",
    }.get(dtype, f"Investigate the repeated '{dtype}' diagnostics.")


def analyze_gaps(findings, diagnostics, cfg):
    """Deterministic cross-finding signals + lifted oracle gaps → improvement suggestions.
    Pure function (no LLM) so it always runs, even offline."""
    from collections import Counter
    imps = []
    # 0. lift the oracle's own gap observations
    for f in findings:
        for g in ((f.get("oracle") or {}).get("gaps") or []):
            imps.append({"target": g.get("target", "vuln_triager"), "gap": g.get("gap", ""),
                         "suggestion": g.get("suggestion", ""), "evidence": [f["id"]],
                         "priority": "medium", "source": "oracle"})
    # A. over-confirmation: verifier confirmed, oracle ran cleanly but could NOT reproduce
    over = {}
    for f in findings:
        o = f.get("oracle") or {}
        if (f["status"] == "confirmed" and o.get("method") == "static_only"
                and not o.get("validated") and not o.get("diagnostics")):
            over.setdefault(ROLE_FOR_CATEGORY.get(f["category"], "vuln_triager"), []).append(f["id"])
    for role, ids in over.items():
        imps.append({"target": role, "priority": "high" if len(ids) >= 2 else "medium",
                     "gap": f"{len(ids)} finding(s) {role} confirmed could not be reproduced by the oracle "
                            "(no operational blocker) — possible over-confirmation.",
                     "suggestion": f"Raise {role}'s bar: require a demonstrated source→sink data-flow path "
                                   "before is_true_positive=true; otherwise return needs_review.",
                     "evidence": ids, "source": "engine"})
    # B. coverage gap: confirmed bugs the scanners missed (LLM-found)
    cov = [f for f in findings if f["status"] in ("confirmed", "new") and "claude" in f.get("tool", "")]
    if cov:
        imps.append({"target": "scanners", "priority": "medium",
                     "gap": f"{len(cov)} confirmed finding(s) were found by the LLM, not the deterministic scanners.",
                     "suggestion": "Add Semgrep rules (or enable a ruleset) for these patterns so the cheap layer "
                                   "catches them next time — see reports/generated-rules/ for variant rules already written.",
                     "evidence": [f["id"] for f in cov], "source": "engine"})
    # C. diagnostic clusters
    for dtype, n in Counter(d["type"] for d in diagnostics).items():
        if n >= cfg.get("gap_analysis", {}).get("min_cluster", 2):
            imps.append({"target": "build" if dtype in ("build_failed", "tool_missing", "harness_compile_error") else "config",
                         "priority": "high" if n >= 3 else "medium",
                         "gap": f"'{dtype}' occurred {n}x this run.", "suggestion": _diag_fix(dtype),
                         "evidence": [], "source": "engine"})
    # D. prescreen miscalibration
    under = [f["id"] for f in findings if (f.get("prescore") or 0) < 0.3
             and (f["status"] in ("confirmed", "new") or (f.get("oracle") or {}).get("validated"))]
    overs = [f["id"] for f in findings if (f.get("prescore") or 0) >= 0.6 and f["status"] == "suppressed"]
    if len(under) >= 2:
        imps.append({"target": "prescreener", "priority": "medium",
                     "gap": f"{len(under)} confirmed finding(s) were pre-scored low (<0.3).",
                     "suggestion": "Prescreener under-rated real bugs — up-weight the CWEs/patterns involved or raise prefilter.keep_fraction.",
                     "evidence": under, "source": "engine"})
    if len(overs) >= 2:
        imps.append({"target": "prescreener", "priority": "low",
                     "gap": f"{len(overs)} suppressed finding(s) were pre-scored high (>=0.6).",
                     "suggestion": "Prescreener over-rated false positives — down-weight those patterns/paths.",
                     "evidence": overs, "source": "engine"})
    # E. panel disagreement
    splits = [f["id"] for f in findings if f["status"] == "needs_review" and (f.get("claude_verdict") or {}).get("votes")]
    if len(splits) >= 2:
        imps.append({"target": "panel", "priority": "medium",
                     "gap": f"primary and second-opinion disagreed on {len(splits)} high-severity finding(s).",
                     "suggestion": "Frequent model disagreement → ambiguous criteria; sharpen the vuln_triager / "
                                   "second_opinion true-positive definition, or add a tie-breaking voter.",
                     "evidence": splits, "source": "engine"})
    return imps


def review_improvements(client, model, findings, diagnostics, signals, cfg):
    """Optional retrospective agent: consolidate/extend the engine+oracle signals into prioritized
    suggestions. One cheap call over a compact digest; returns [] offline or on failure."""
    if client is None or not cfg.get("improvement_review", {}).get("enabled", True):
        return []
    from collections import Counter
    digest = {
        "by_status": dict(Counter(f["status"] for f in findings)),
        "confirmed_by_category": dict(Counter(f["category"] for f in findings if f["status"] in ("confirmed", "new"))),
        "oracle_methods": dict(Counter((f.get("oracle") or {}).get("method") for f in findings if f.get("oracle"))),
        "diagnostic_types": dict(Counter(d["type"] for d in diagnostics)),
        "engine_signals": signals,
    }
    txt = run_agent(client, model, load_prompt("improvement_reviewer"),
                    "Review this SAST run digest and propose concrete agent/config improvements.\n\n"
                    + json.dumps(digest, indent=2, default=str), [], {}, label="improvement_review")
    out = _parse(txt, "synthesis")
    res = []
    for i in (out if isinstance(out, list) else []):
        if isinstance(i, dict) and i.get("target") and i.get("suggestion"):
            res.append({"target": i["target"], "gap": i.get("gap", ""), "suggestion": i["suggestion"],
                        "evidence": i.get("evidence", []), "priority": i.get("priority", "medium"),
                        "source": "review"})
    return res


# --------------------------------------------------------------------------- #
# Synthesis (pure Python — deterministic, no LLM)
# --------------------------------------------------------------------------- #
def confidence(f):
    v = f.get("claude_verdict") or {}
    base = {"low": 0.4, "medium": 0.7, "high": 0.9}.get(v.get("confidence"), f.get("prescore") or 0.3)
    base += min(0.15, 0.05 * max(0, len(f.get("corroborating_tools", [])) - 1))
    votes = v.get("votes") or []
    if len(votes) >= 2 and all(x.get("is_true_positive") for x in votes):
        base += 0.05
    if (f.get("oracle") or {}).get("validated"):
        base = 0.99
    return round(min(1.0, base), 2)


ALLOWED_VERDICT_KEYS = {"is_true_positive", "confidence", "reasoning", "remediation",
                        "exploitability", "reachability", "votes"}
CATEGORIES = {"secret", "memory_safety", "injection", "crypto", "deserialization",
              "path_traversal", "dependency", "misconfig", "auth", "other"}


def absorb_verdict(f, verdict):
    """Apply a verifier verdict to the finding. The model also returns id/severity/category/cwe in
    its verdict — those belong on the FINDING (the verifier may reassess severity/category), not
    inside `claude_verdict`, which the schema restricts to a fixed key set. So: lift the reassessed
    fields onto the finding (guarded against the enums) and store only the allowed verdict keys."""
    if not verdict:
        f["claude_verdict"] = None
        return
    if verdict.get("severity") in ORDER:
        f["severity"] = verdict["severity"]
    if verdict.get("category") in CATEGORIES:
        f["category"] = verdict["category"]
    cwe = verdict.get("cwe")
    if isinstance(cwe, list) and cwe and all(isinstance(c, str) and re.match(r"^CWE-\d+$", c) for c in cwe):
        f["cwe"] = cwe
    f["claude_verdict"] = {k: verdict[k] for k in ALLOWED_VERDICT_KEYS if k in verdict}


def finalize_status(f, verdict, panel_agree, cfg):
    floor = cfg.get("scanner_severity_floor", True)
    if verdict is None:
        f["claude_verdict"] = None
        return "deferred"
    absorb_verdict(f, verdict)  # lifts severity/category/cwe onto f, trims claude_verdict to the schema
    scanner_high = sev_idx(f["severity"]) >= sev_idx("high") and f["tool"] != "claude"
    if not verdict.get("is_true_positive", False):
        return "needs_review" if (floor and scanner_high) else "suppressed"
    if panel_agree is False:
        return "needs_review"
    return "new" if f["tool"] == "claude" else "confirmed"


def synthesize(findings, meta, cfg, primary, prescreen_model, improvements=None):
    by_sev = {s: 0 for s in ORDER}
    by_status = {s: 0 for s in ("confirmed", "suppressed", "new", "needs_review", "deferred")}
    by_baseline = {s: 0 for s in ("introduced", "preexisting", "waived")}
    oracle_n = 0
    for f in findings:
        f["confidence_score"] = confidence(f)
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1
        if f.get("baseline_status") in by_baseline:
            by_baseline[f["baseline_status"]] += 1
        if (f.get("oracle") or {}).get("validated"):
            oracle_n += 1
        f.pop("message", None)  # internal field, not in the schema
    # Read the version from the schema so the two can never drift.
    schema_version = json.loads(SCHEMA.read_text())["properties"]["schema_version"]["const"]
    summary = {
        "schema_version": schema_version,
        "scan": {
            "scope": meta.get("scope", "full"),
            "repository": os.environ.get("CI_PROJECT_PATH"),
            "branch": os.environ.get("CI_COMMIT_BRANCH") or os.environ.get("CI_COMMIT_REF_NAME"),
            "merge_request": os.environ.get("CI_MERGE_REQUEST_IID"),
            "commit": meta.get("head") or os.environ.get("CI_COMMIT_SHA", "unknown"),
            "base_commit": meta.get("base"),
            "started_at": meta.get("started_at", now_iso()),
            "completed_at": now_iso(),
            "triage_model": primary, "prefilter_model": prescreen_model,
            "tools": [{"name": t["name"], "version": t.get("version"), "status": t.get("status", "ran")}
                      for t in meta.get("tools", [])],
        },
        "totals": {
            "raw_findings": meta.get("raw_findings", len(findings)),
            "oracle_validated": oracle_n,
            "by_severity": by_sev, "by_status": by_status, "by_baseline": by_baseline,
        },
        "diagnostics": list(_DIAG),
        "improvements": improvements or [],
        "findings": findings,
    }
    (R / "sast-summary.json").write_text(json.dumps(summary, indent=2))
    (R / "diagnostics.json").write_text(json.dumps(list(_DIAG), indent=2))
    (R / "improvements.json").write_text(json.dumps(improvements or [], indent=2))
    write_sarif(findings)
    write_markdown(summary)
    return summary


def write_sarif(findings):
    merged_path = R / "merged.sarif"
    if not merged_path.exists():
        return
    doc = json.loads(merged_path.read_text())
    fmap = {}
    for f in findings:
        loc = f["location"]
        fmap[cluster_key(loc.get("file"), loc.get("start_line"), f.get("cwe", []), f["category"])] = f
    for run in doc.get("runs", []):
        for res in run.get("results", []):
            ploc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            file = ploc.get("artifactLocation", {}).get("uri", "")
            line = ploc.get("region", {}).get("startLine")
            cwe = list((res.get("properties") or {}).get("cwe", []))
            cwe += [f"CWE-{m}" for m in re.findall(r"CWE-(\d+)", json.dumps(res))]
            f = None
            for key in {cluster_key(file, line, cwe, c) for c in
                        ("memory_safety", "secret", "injection", "other")}:
                if key in fmap:
                    f = fmap[key]; break
            if not f:
                continue
            v = f.get("claude_verdict") or {}
            res.setdefault("properties", {}).update({
                "status": f["status"], "confidence_score": f["confidence_score"],
                "reachability": v.get("reachability"), "oracle": f.get("oracle"),
            })
            if f["status"] == "suppressed":
                res["suppressions"] = [{"kind": "external",
                                        "justification": v.get("reasoning", "triaged false positive")}]
    (R / "sast-report.sarif").write_text(json.dumps(doc, indent=2))


def write_markdown(summary):
    t, s = summary["totals"]["by_severity"], summary["totals"]["by_status"]
    lines = ["# SAST report — scanners + LLM analysis + oracle validation", "",
             f"Scope `{summary['scan']['scope']}` · commit `{summary['scan']['commit'][:12]}` · "
             f"model `{summary['scan']['triage_model']}`", "",
             f"| crit | high | med | low | confirmed | 🔬 oracle | suppressed | new | needs review |",
             f"|---|---|---|---|---|---|---|---|---|",
             f"| {t['critical']} | {t['high']} | {t['medium']} | {t['low']} | {s['confirmed']} | "
             f"{summary['totals']['oracle_validated']} | {s['suppressed']} | {s['new']} | {s['needs_review']} |",
             ""]
    confirmed = [f for f in summary["findings"] if f["status"] in ("confirmed", "new")]
    if confirmed:
        lines.append("## Confirmed")
        for f in sorted(confirmed, key=lambda x: -sev_idx(x["severity"])):
            v = f.get("claude_verdict") or {}
            mark = "🔬 " if (f.get("oracle") or {}).get("validated") else ""
            loc = f["location"]
            lines.append(f"- {mark}`{f['severity']}` **{f['rule_id']}** "
                         f"({', '.join(f.get('cwe', [])) or 'no CWE'}) — "
                         f"`{loc['file']}:{loc.get('start_line')}` — {v.get('remediation') or f.get('title','')}")
    nr = [f for f in summary["findings"] if f["status"] == "needs_review"]
    if nr:
        lines += ["", "## Needs human review (scanner floor / panel disagreement)"]
        for f in nr:
            lines.append(f"- `{f['severity']}` **{f['rule_id']}** — `{f['location']['file']}:{f['location'].get('start_line')}`")
    sup = [f for f in summary["findings"] if f["status"] == "suppressed"]
    if sup:
        lines += ["", "## Suppressed (with reasons)"]
        for f in sup:
            lines.append(f"- **{f['rule_id']}** `{f['location']['file']}:{f['location'].get('start_line')}` — "
                         f"{(f.get('claude_verdict') or {}).get('reasoning','')}")
    diags = summary.get("diagnostics", [])
    if diags:
        lines += ["", "## ⚠️ Operational diagnostics (iterate on these — not security findings)"]
        for d in diags[:40]:
            fid = f" `[{d['finding_id']}]`" if d.get("finding_id") else ""
            lines.append(f"- `{d['stage']}/{d['type']}`{fid} — {d['detail']}")
    imps = summary.get("improvements", [])
    if imps:
        rank = {"high": 0, "medium": 1, "low": 2}
        lines += ["", "## 🔧 Suggested improvements (where the agents/config fell short)"]
        for i in sorted(imps, key=lambda x: rank.get(x.get("priority", "medium"), 1)):
            ev = f" ({len(i['evidence'])} finding(s))" if i.get("evidence") else ""
            lines.append(f"- **[{i.get('priority', 'medium')}] {i['target']}** _{i.get('source')}_{ev}: "
                         f"{i['gap']} → {i['suggestion']}")
    lines += ["", "> ⚠️ Static analysis catches a subset of memory-safety defects. The oracle adds "
              "ASan/UBSan validation for buildable targets; complement with Valgrind in a test stage."]
    (R / "sast-report.md").write_text("\n".join(lines))


def validate_summary(summary):
    try:
        import jsonschema
        jsonschema.validate(summary, json.loads(SCHEMA.read_text()))
        print("[triage] summary validated against schema")
    except ImportError:
        print("[triage] jsonschema not installed; skipping validation", file=sys.stderr)
    except Exception as exc:
        print(f"[triage] SCHEMA VALIDATION FAILED: {exc}", file=sys.stderr)
        raise


# --------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser(description="AI triage via Amazon Bedrock (no Claude Code).")
    ap.add_argument("--config", default=str(CONFIG))
    ap.add_argument("--update-baseline", action="store_true",
                    default=os.environ.get("SAST_UPDATE_BASELINE") == "1",
                    help="Persist verdicts to the baseline. Run on the default branch / scheduled, NOT on MRs.")
    args = ap.parse_args()
    _DIAG.clear()
    cfg = yaml.safe_load(Path(args.config).read_text())
    primary, prescreen_model, second_model = models(cfg)
    global _BEDROCK_CFG
    _BEDROCK_CFG = cfg.get("bedrock", {})
    bccfg = _BEDROCK_CFG.get("cache", {})
    if bccfg.get("enabled", True) and not OFFLINE:
        cache_load(REPO_ROOT / bccfg.get("path", ".sast-cache/llm-cache.json"))

    findings = json.loads((R / "normalized-findings.json").read_text()) if (R / "normalized-findings.json").exists() else []
    meta = json.loads((R / "scan-meta.json").read_text()) if (R / "scan-meta.json").exists() else {}
    meta["raw_findings"] = len(findings)
    meta.setdefault("started_at", now_iso())
    for t in meta.get("tools", []):  # surface scanners that errored during stage 1
        if t.get("status") == "error":
            record_diag("scan", "scanner_error", f"{t.get('name')} reported an error")
    base, head = meta.get("base"), meta.get("head", "HEAD")
    print(f"[triage] {len(findings)} raw findings, scope={meta.get('scope')}, offline={OFFLINE}", file=sys.stderr)

    client = make_client()

    # 0. Baseline: carry prior verdicts forward, apply waivers; only NEW findings need triage.
    bcfg = cfg.get("baseline", {})
    baseline_db = {}
    if bcfg.get("enabled", True):
        baseline_db = load_baseline(REPO_ROOT / bcfg.get("path", "sast/baseline.json"))
        waivers = load_waivers(REPO_ROOT / bcfg.get("waivers_path", "sast/waivers.yml"))
        to_triage = apply_baseline(findings, baseline_db, waivers)
    else:
        for f in findings:
            f["baseline_status"] = "introduced"
            f["fingerprint"] = f.get("fingerprint") or fingerprint(f)
        to_triage = findings
    print(f"[triage] baseline: {len(to_triage)} introduced, "
          f"{len(findings) - len(to_triage)} preexisting/waived (carried)", file=sys.stderr)

    # 1. Semantic analysis: net-new candidates, deduped vs baseline + existing fingerprints.
    sem, known_fps = [], {f.get("fingerprint") for f in findings} | set(baseline_db.keys())
    for c in ([] if OFFLINE else semantic_analysis(client, primary, cfg, base, head)):
        c.setdefault("fingerprint", fingerprint(c)); c["baseline_status"] = "introduced"
        if c["fingerprint"] not in known_fps:
            known_fps.add(c["fingerprint"]); sem.append(c)
    print(f"[triage] semantic-analyzer added {len(sem)} candidates", file=sys.stderr)

    # 2. Pre-screen + select escalation (over the introduced findings only).
    if not OFFLINE:
        prescreen(client, prescreen_model, to_triage, cfg)
    escalate = select_escalation(to_triage, cfg)
    esc_ids = {f["id"] for f in escalate}
    print(f"[triage] escalating {len(escalate)}/{len(to_triage)} introduced findings", file=sys.stderr)

    # 3. Per-finding verification (parallel).
    verdicts = {}
    if not OFFLINE and escalate:
        with cf.ThreadPoolExecutor(max_workers=8) as ex:
            for fid, v in ex.map(lambda f: verify_one(client, primary, f), escalate):
                verdicts[fid] = v

    # 4. panel + 5. oracle, then status — over escalated scanner findings + semantic candidates.
    panel_sev = cfg.get("verification", {}).get("panel_min_severity", "high")
    agree_req = cfg.get("verification", {}).get("agreement_required", True)
    oracle_cfg = cfg.get("oracle", {})
    pool = escalate + sem
    for f in pool:
        verdict = f.get("claude_verdict") if f["tool"] == "claude" else verdicts.get(f["id"])
        panel_agree = None
        if (not OFFLINE and verdict and verdict.get("is_true_positive")
                and sev_idx(f["severity"]) >= sev_idx(panel_sev)):
            f["claude_verdict"] = verdict
            so = second_opinion(client, second_model, f)
            if so:
                verdict["votes"] = [
                    {"model": primary, "is_true_positive": True, "confidence": verdict.get("confidence", "medium")},
                    {"model": second_model, "is_true_positive": bool(so.get("is_true_positive")), "confidence": so.get("confidence", "medium")},
                ]
                panel_agree = bool(so.get("is_true_positive")) or not agree_req
        f["status"] = finalize_status(f, verdict, panel_agree, cfg)
        if (not OFFLINE and oracle_cfg.get("enabled", True) and f["status"] in ("confirmed", "new")
                and sev_idx(f["severity"]) >= sev_idx(oracle_cfg.get("min_severity", "high"))
                and f["category"] in RUNNABLE_CATEGORIES):
            o = validate_oracle(client, primary, f, cfg)
            if o:
                f["oracle"] = {k: o.get(k) for k in
                               ("validated", "method", "signal", "command", "exit_code", "notes", "diagnostics", "gaps")}

    # introduced-but-not-escalated -> deferred (preexisting/waived keep their carried status)
    for f in to_triage:
        if f["id"] not in esc_ids:
            f["status"] = "deferred"
            f["claude_verdict"] = None

    # 5b. Symbolic-execution oracle (opt-in angr tier): C/C++ memory-safety findings the cheaper
    #     oracle could NOT trigger (validated != true). Narrow + expensive → capped per run.
    scfg = cfg.get("symbolic", {})
    if not OFFLINE and scfg.get("enabled", False):
        targets = [f for f in pool
                   if f["status"] in ("confirmed", "new") and f["category"] == "memory_safety"
                   and Path(f["location"].get("file", "")).suffix.lower() in C_CPP_EXT
                   and sev_idx(f["severity"]) >= sev_idx(scfg.get("min_severity", "high"))
                   and not (f.get("oracle") or {}).get("validated")]
        for f in targets[:scfg.get("max_targets", 3)]:
            o = symbolic_validate(client, primary, f, cfg)
            if o and o.get("validated"):
                f["oracle"] = {k: o.get(k) for k in
                               ("validated", "method", "signal", "command", "exit_code", "notes", "diagnostics", "gaps")}
        if targets:
            print(f"[triage] symbolic tier attempted {min(len(targets), scfg.get('max_targets', 3))} "
                  f"target(s)", file=sys.stderr)

    # 6. Variant analysis: sweep the repo for siblings of the confirmed findings.
    confirmed = [f for f in pool if f["status"] in ("confirmed", "new")]
    variants = variant_analysis(client, primary, second_model, confirmed, known_fps, cfg)
    print(f"[triage] variant analysis added {len(variants)} verified siblings", file=sys.stderr)

    all_findings = findings + sem + variants
    R.mkdir(parents=True, exist_ok=True)
    (R / "verdicts.json").write_text(json.dumps(verdicts, indent=2, default=str))

    # 7. Self-improvement: deterministic gap signals + lifted oracle gaps + optional retrospective.
    improvements = analyze_gaps(all_findings, _DIAG, cfg)
    if not OFFLINE:
        imodel = os.environ.get("SAST_IMPROVEMENT_MODEL") or cfg.get("improvement_review", {}).get("model", "sonnet")
        imodel = {"sonnet": second_model, "opus": primary}.get(imodel, imodel)
        improvements += review_improvements(client, imodel, all_findings, _DIAG, improvements, cfg)
    print(f"[triage] {len(improvements)} improvement suggestion(s)", file=sys.stderr)

    summary = synthesize(all_findings, meta, cfg, primary, prescreen_model, improvements)
    validate_summary(summary)
    if args.update_baseline and bcfg.get("enabled", True):
        update_baseline(all_findings, REPO_ROOT / bcfg.get("path", "sast/baseline.json"))
        print("[triage] baseline updated", file=sys.stderr)
    cache_save()
    print(f"[triage] wrote reports/sast-summary.json — {summary['totals']['by_status']} · "
          f"baseline={summary['totals']['by_baseline']} · oracle_validated={summary['totals']['oracle_validated']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
