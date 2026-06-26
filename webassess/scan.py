#!/usr/bin/env python3
"""Deterministic DAST breadth layer — OWASP ZAP + Nuclei against in-scope targets only.

Analogous to the SAST scanner layer: produces candidate findings the LLM then verifies. Every
scanner is gated by (enabled AND binary present AND scope authorized) and is pointed only at
scope.targets. Missing binary / disabled / not authorized → recorded status, no crash.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile

from scope import Scope

SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
       "informational": "info", "info": "info", "unknown": "low"}


def have(binary):
    return shutil.which(binary) is not None


def _norm(source, rule_id, title, severity, url, cwe=None, owasp=None, param=None, evidence=None):
    import hashlib
    fid = hashlib.sha256(f"{source}|{rule_id}|{url}|{param}".encode()).hexdigest()[:16]
    return {"id": fid, "fingerprint": fid, "source": source, "corroborating_sources": [source],
            "rule_id": rule_id, "title": (title or "")[:200], "owasp": owasp,
            "cwe": cwe or [], "category": "other", "severity": SEV.get((severity or "low").lower(), "low"),
            "status": "needs_review", "baseline_status": None, "prescore": None, "confidence_score": None,
            "location": {"url": url, "method": "GET", "param": param},
            "evidence": ({"note": evidence} if evidence else None), "verdict": None, "oracle": None}


def run_nuclei(scope: Scope, cfg) -> tuple[str, list]:
    if not cfg.get("scanners", {}).get("nuclei", {}).get("enabled", True):
        return "disabled", []
    if not have("nuclei"):
        return "skipped", []
    templates = cfg["scanners"]["nuclei"].get("templates", "cves,exposures,misconfiguration")
    out = []
    for target in scope.targets:
        cp = subprocess.run(["nuclei", "-u", target, "-jsonl", "-silent", "-rl",
                             str(int(scope.rate_limit_per_sec) or 5), "-t", templates],
                            capture_output=True, text=True, timeout=scope.max_duration_seconds)
        for line in cp.stdout.splitlines():
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = r.get("info", {})
            out.append(_norm("nuclei", r.get("template-id", "nuclei"), info.get("name"),
                             info.get("severity"), r.get("matched-at") or r.get("host") or target,
                             cwe=[f"CWE-{c}" for c in (info.get("classification", {}) or {}).get("cwe-id", []) or []
                                  if str(c).isdigit()]))
    return "ran", out


def run_zap(scope: Scope, cfg) -> tuple[str, list]:
    if not cfg.get("scanners", {}).get("zap", {}).get("enabled", True):
        return "disabled", []
    runner = "zap-baseline.py" if have("zap-baseline.py") else None
    if not runner:
        return "skipped", []
    out = []
    # private, per-run temp dir (0o700) with a unique file per target — no shared /tmp path
    # (TOCTOU / symlink / injection on shared runners).
    with tempfile.TemporaryDirectory(prefix="zap-") as tmpdir:
        os.chmod(tmpdir, 0o700)
        for i, target in enumerate(scope.targets):
            results = os.path.join(tmpdir, f"zap-out-{i}.json")
            subprocess.run([runner, "-t", target, "-J", results, "-I"],
                           capture_output=True, text=True, timeout=scope.max_duration_seconds)
            try:
                with open(results) as fh:
                    doc = json.load(fh)
            except (OSError, json.JSONDecodeError):
                continue
            for site in doc.get("site", []):
                for a in site.get("alerts", []):
                    lvl = {"3": "high", "2": "medium", "1": "low", "0": "info"}.get(str(a.get("riskcode")), "low")
                    inst = (a.get("instances") or [{}])[0]
                    out.append(_norm("zap", a.get("pluginid", "zap"), a.get("alert"), lvl,
                                     inst.get("uri", target), cwe=([f"CWE-{a['cweid']}"] if a.get("cweid") else None),
                                     param=inst.get("param"), evidence=a.get("desc")))
    return "ran", out


def scan(scope: Scope, cfg):
    """Run all enabled+present scanners against in-scope targets. Returns (findings, statuses)."""
    scope.assert_authorized()
    findings, statuses = [], []
    for name, runner in (("zap", run_zap), ("nuclei", run_nuclei)):
        try:
            status, fs = runner(scope, cfg)
        except Exception as exc:  # never let one scanner abort the assessment
            status, fs = "error", []
            print(f"[scan] {name} error: {exc}")
        statuses.append({"name": name, "status": status, "version": None})
        findings += fs
    return findings, statuses
