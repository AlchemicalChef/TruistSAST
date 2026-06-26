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
import sys
from datetime import date, datetime
from fnmatch import fnmatch
from pathlib import Path


def fingerprint(f: dict) -> str:
    loc = f.get("location", {}) or {}
    file = loc.get("file", "")
    snippet = loc.get("snippet")
    cwe = f.get("cwe") or []
    primary = cwe[0] if cwe else f.get("category", "other")
    if snippet:
        # snippet present → line-insensitive (survives line shifts); a real edit
        # changes the code and so the fingerprint, re-opening it for triage.
        code = re.sub(r"\s+", " ", snippet).strip().lower()
    else:
        # no snippet: rule_id alone collapses distinct findings (same file+CWE+rule,
        # different lines). Fold in a coarse start_line bucket so they stay distinct
        # while still tolerating small line drift.
        rule = (f.get("rule_id") or "").strip().lower()
        line = loc.get("start_line")
        bucket = "" if line is None else str(int(line) // 10)
        code = f"{rule}#{bucket}"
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
    except (OSError, ImportError) as e:
        # file unreadable / yaml unavailable: warn loudly — do NOT silently disable
        # all suppressions by returning [].
        print(f"[baseline] WARNING: could not load waivers from {path}: {e!r}", file=sys.stderr)
        return []
    except Exception as e:  # yaml.YAMLError and friends — malformed file
        print(f"[baseline] WARNING: unparseable waivers file {path}: {e!r}", file=sys.stderr)
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return data.get("waivers", [])
    print(f"[baseline] WARNING: mis-shaped waivers file {path}: expected list or "
          f"{{'waivers': [...]}}, got {type(data).__name__}", file=sys.stderr)
    return []


def _to_date(exp) -> date | None:
    """Coerce a YAML expiry into a date. YAML may parse `2026-12-31 10:00:00` as a
    datetime (or a bare date); fall back to parsing the leading YYYY-MM-DD of a string.
    Returns None on failure so callers can decide a fail-safe policy."""
    if isinstance(exp, datetime):
        return exp.date()
    if isinstance(exp, date):
        return exp
    try:
        return date.fromisoformat(str(exp)[:10])
    except (ValueError, TypeError):
        return None


def _waiver_matches(f: dict, fp: str, w: dict, today: date) -> bool:
    exp = w.get("expires")
    if exp:
        exp_date = _to_date(exp)
        if exp_date is None:
            # unparseable expiry: fail SAFE — keep suppressing — but warn so the
            # bad waiver gets fixed instead of silently dropping suppression.
            print(f"[baseline] WARNING: unparseable waiver expiry {exp!r}; "
                  f"keeping suppression active (fail-safe)", file=sys.stderr)
        elif exp_date < today:
            return False  # expired → no longer suppresses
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
                    "confidence": b.get("confidence") or "medium",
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
            "confidence": v.get("confidence") or "medium",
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
