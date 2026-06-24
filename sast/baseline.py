#!/usr/bin/env python3
"""Findings baseline + waivers — cross-run suppression memory.

Two problems this solves:
  1. Don't re-triage (and re-pay for) findings already adjudicated in a prior run.
  2. Surface only what's NEW on an MR, and support auditable waivers with an expiry.

A finding is matched to history by a LINE-INSENSITIVE `fingerprint` (file + primary CWE/category +
normalized code), so it survives line shifts; a real code edit changes the normalized code and
therefore the fingerprint, which correctly re-opens it for triage.

baseline_status values:
  introduced  — not in the baseline (new since last accepted run) → triage it
  preexisting — in the baseline → carry the prior verdict forward, skip re-triage
  waived      — matches an unexpired waiver → suppressed, never blocks

Baseline store (JSON, committed): { fingerprint: {status, is_true_positive, severity, rule_id,
  file, reasoning, first_seen, last_seen} }.
Waivers (YAML, committed): list of { fingerprint? | (rule_id + path-glob)?, reason, approver, expires }.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import date
from fnmatch import fnmatch
from pathlib import Path


def fingerprint(f: dict) -> str:
    loc = f.get("location", {}) or {}
    file = loc.get("file", "")
    snippet = loc.get("snippet")
    cwe = f.get("cwe") or []
    primary = cwe[0] if cwe else f.get("category", "other")
    code = re.sub(r"\s+", " ", (snippet or f.get("rule_id", "") or "")).strip().lower()
    return hashlib.sha256(f"{file}|{primary}|{code}".encode()).hexdigest()[:16]


def load_baseline(path: Path) -> dict:
    if path and path.exists():
        try:
            return json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def load_waivers(path: Path) -> list:
    if not path or not path.exists():
        return []
    try:
        import yaml
        data = yaml.safe_load(path.read_text()) or []
        return data if isinstance(data, list) else data.get("waivers", [])
    except Exception:
        return []


def _waiver_matches(f: dict, fp: str, w: dict, today: date) -> bool:
    exp = w.get("expires")
    if exp:
        try:
            if date.fromisoformat(str(exp)) < today:
                return False  # expired → no longer suppresses
        except ValueError:
            return False
    if w.get("fingerprint"):
        return w["fingerprint"] == fp
    rule_ok = (not w.get("rule_id")) or w["rule_id"] == f.get("rule_id")
    path_ok = (not w.get("path")) or fnmatch(f.get("location", {}).get("file", ""), w["path"])
    return bool((w.get("rule_id") or w.get("path")) and rule_ok and path_ok)


def apply_baseline(findings: list, baseline: dict, waivers: list, today: date | None = None) -> list:
    """Annotate each finding with baseline_status (+ carry prior verdicts / waivers).
    Returns the subset that still needs LLM triage (the 'introduced' ones)."""
    today = today or date.today()
    to_triage = []
    for f in findings:
        fp = f.get("fingerprint") or fingerprint(f)
        f["fingerprint"] = fp
        match = next((w for w in waivers if _waiver_matches(f, fp, w, today)), None)
        if match:
            f["baseline_status"] = "waived"
            f["status"] = "suppressed"
            f["waiver"] = {"reason": match.get("reason"), "approver": match.get("approver"),
                           "expires": str(match.get("expires")) if match.get("expires") else None}
            f["claude_verdict"] = None
        elif fp in baseline:
            b = baseline[fp]
            f["baseline_status"] = "preexisting"
            f["status"] = b.get("status", "needs_review")
            if b.get("reasoning") is not None:
                f["claude_verdict"] = {
                    "is_true_positive": bool(b.get("is_true_positive")),
                    "confidence": b.get("confidence", "medium"),
                    "reasoning": b.get("reasoning"),
                    "remediation": b.get("remediation"), "exploitability": None,
                    "reachability": None, "votes": None,
                }
        else:
            f["baseline_status"] = "introduced"
            to_triage.append(f)
    return to_triage


def update_baseline(findings: list, path: Path, today: date | None = None) -> None:
    """Persist adjudicated verdicts. Run on the default branch / scheduled pipeline, not on MRs."""
    today = (today or date.today()).isoformat()
    existing = load_baseline(path)
    out = {}
    for f in findings:
        if f.get("status") in ("deferred",) or f.get("baseline_status") == "waived":
            continue
        fp = f.get("fingerprint") or fingerprint(f)
        v = f.get("claude_verdict") or {}
        prior = existing.get(fp, {})
        out[fp] = {
            "status": f["status"],
            "is_true_positive": v.get("is_true_positive"),
            "confidence": v.get("confidence"),
            "severity": f.get("severity"),
            "rule_id": f.get("rule_id"),
            "file": f.get("location", {}).get("file"),
            "reasoning": v.get("reasoning"),
            "remediation": v.get("remediation"),
            "first_seen": prior.get("first_seen", today),
            "last_seen": today,
        }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2, sort_keys=True))
