#!/usr/bin/env python3
"""Merge per-tool SARIF into one canonical log + a flat normalized findings list.

Outputs:
  reports/merged.sarif            — all runs concatenated; canonical, audit-grade.
  reports/normalized-findings.json — flat, deduped, severity/category-normalized list
                                     that the Claude `sast-triage` skill consumes.

Normalization is deterministic and conservative: it never changes a tool's verdict,
only maps levels/CWEs to the common vocabulary and assigns a stable id so triage and
the gate can refer to the same finding.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from baseline import fingerprint  # line-insensitive id for cross-run matching

REPO_ROOT = Path(os.environ.get("SAST_REPO_ROOT", ".")).resolve()
RAW_DIR = REPO_ROOT / "reports" / "raw"
MERGED_SARIF = REPO_ROOT / "reports" / "merged.sarif"
NORMALIZED = REPO_ROOT / "reports" / "normalized-findings.json"

LEVEL_TO_SEV = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
CWE_RE = re.compile(r"CWE-(\d+)", re.I)

# rule-id / tool substrings → category. Triage refines these; this is a first guess.
MEMORY_HINTS = ("buffer", "overflow", "leak", "use-after-free", "uaf", "uninit",
                "outofbounds", "nullpointer", "doublefree", "memleak", "CWE-120",
                "CWE-122", "CWE-415", "CWE-416", "CWE-787", "CWE-401", "CWE-476")
SECRET_HINTS = ("secret", "gitleaks", "api-key", "apikey", "token", "password",
                "credential", "aws", "private-key")
INJECTION_HINTS = ("injection", "sqli", "sql", "command", "exec", "eval", "xss",
                   "CWE-78", "CWE-79", "CWE-89", "CWE-94")
CRYPTO_HINTS = ("crypto", "cipher", "md5", "sha1", "weak-hash", "CWE-327", "CWE-326")
DESERIAL_HINTS = ("pickle", "deserial", "yaml.load", "CWE-502")
PATH_HINTS = ("path-traversal", "traversal", "CWE-22", "CWE-23")
DEP_HINTS = ("cve-", "vulnerab", "outdated", "advisory")
MISCONFIG_HINTS = ("misconfig", "dockerfile", "terraform", "kubernetes")


def severity_from_result(res: dict) -> str:
    sev = LEVEL_TO_SEV.get(res.get("level", "warning"), "medium")
    ss = (res.get("properties") or {}).get("security-severity")
    if ss:
        try:
            v = float(ss)
            sev = ("critical" if v >= 9 else "high" if v >= 7
                   else "medium" if v >= 4 else "low" if v > 0 else "info")
        except (TypeError, ValueError):
            pass
    return sev


def categorize(tool: str, rule_id: str, cwe: list[str]) -> str:
    blob = f"{tool} {rule_id} {' '.join(cwe)}".lower()
    table = [
        (SECRET_HINTS, "secret"), (MEMORY_HINTS, "memory_safety"),
        (INJECTION_HINTS, "injection"), (CRYPTO_HINTS, "crypto"),
        (DESERIAL_HINTS, "deserialization"), (PATH_HINTS, "path_traversal"),
        (MISCONFIG_HINTS, "misconfig"), (DEP_HINTS, "dependency"),
    ]
    for hints, cat in table:
        if any(h.lower() in blob for h in hints):
            return cat
    if tool in ("cppcheck", "clang-tidy", "flawfinder"):
        return "memory_safety"
    if tool == "trivy":
        return "dependency"
    return "other"


def extract_cwe(res: dict) -> list[str]:
    props = res.get("properties") or {}
    cwe = list(props.get("cwe", []) or [])  # properties.cwe is authoritative → first
    # Scope the regex sweep to fields that actually carry CWEs, so an incidental
    # CWE elsewhere in the result can't be captured as the primary (which seeds the
    # fingerprint): properties.tags, message.text, and rule taxa if present.
    scoped: list[str] = []
    scoped += [str(t) for t in (props.get("tags") or [])]
    scoped.append((res.get("message") or {}).get("text", ""))
    for taxa in (res.get("taxa") or []):
        if isinstance(taxa, dict):
            scoped += [str(taxa.get("id", "")), str(taxa.get("name", ""))]
    cwe += [f"CWE-{mm}" for s in scoped for mm in CWE_RE.findall(s)]
    # normalize/dedup
    seen, out = set(), []
    for c in cwe:
        c = c.upper() if c.upper().startswith("CWE-") else f"CWE-{c}"
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def stable_id(tool, rule_id, file, line, snippet) -> str:
    key = f"{tool}|{rule_id}|{file}|{line}|{snippet or ''}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def cluster_key(file, line, cwe, category, rule_id=None, message=None, snippet=None) -> str:
    """Cluster findings across tools: same file + line + primary CWE (or category)
    is treated as one bug, so cppcheck/flawfinder/semgrep reporting it collapse into
    a single triage with a corroborating-tools list (a multi-source agreement signal).

    Line-less findings (dependency/secret/misconfig) all share `file|None|primary`,
    which would collapse distinct CVEs/secrets in one file into one entry. When line
    is None, add a discriminator (rule_id + a short hash of message/snippet) so
    distinct findings stay distinct."""
    primary = cwe[0] if cwe else category
    if line is None:
        disc = hashlib.sha256(f"{rule_id or ''}|{message or snippet or ''}".encode()).hexdigest()[:12]
        return f"{file}|None|{primary}|{disc}"
    return f"{file}|{line}|{primary}"


def main() -> int:
    runs = []
    normalized: dict[str, dict] = {}
    for sarif_path in sorted(RAW_DIR.glob("*.sarif")):
        try:
            doc = json.loads(sarif_path.read_text())
        except (json.JSONDecodeError, OSError):
            continue
        for run in doc.get("runs", []):
            runs.append(run)
            tool = run.get("tool", {}).get("driver", {}).get("name", sarif_path.stem)
            for res in run.get("results", []):
                rule_id = res.get("ruleId") or "unknown"
                loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
                file = loc.get("artifactLocation", {}).get("uri", "")
                region = loc.get("region", {})
                line = region.get("startLine")
                snippet = (region.get("snippet") or {}).get("text")
                msg = (res.get("message") or {}).get("text", "")
                cwe = extract_cwe(res)
                cat = categorize(tool, rule_id, cwe)
                sev = severity_from_result(res)
                ckey = cluster_key(file, line, cwe, cat, rule_id, msg, snippet)
                order = ["info", "low", "medium", "high", "critical"]
                if ckey in normalized:
                    # same bug from another tool: corroborate, take max severity, union CWEs.
                    e = normalized[ckey]
                    if order.index(sev) > order.index(e["severity"]):
                        e["severity"] = sev
                    if tool not in e["corroborating_tools"]:
                        e["corroborating_tools"].append(tool)
                        e["tool"] = ",".join(e["corroborating_tools"])
                    for c in cwe:
                        if c not in e["cwe"]:
                            e["cwe"].append(c)
                else:
                    entry = {
                        "id": stable_id(tool, rule_id, file, line, snippet),
                        "tool": tool, "corroborating_tools": [tool],
                        "rule_id": rule_id, "title": msg[:200], "cwe": cwe,
                        "category": cat, "severity": sev,
                        "status": "needs_review",  # pre-triage default
                        "prescore": None, "confidence_score": None,
                        "baseline_status": None, "variant_of": None, "waiver": None,
                        "location": {"file": file, "start_line": line,
                                     "end_line": region.get("endLine"), "snippet": snippet},
                        "message": msg,
                        "claude_verdict": None, "oracle": None,
                    }
                    entry["fingerprint"] = fingerprint(entry)
                    normalized[ckey] = entry

    merged = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0", "runs": runs,
    }
    MERGED_SARIF.parent.mkdir(parents=True, exist_ok=True)
    MERGED_SARIF.write_text(json.dumps(merged, indent=2))
    NORMALIZED.write_text(json.dumps(list(normalized.values()), indent=2))
    print(f"[merge] {len(runs)} runs, {len(normalized)} unique findings -> "
          f"{NORMALIZED.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
