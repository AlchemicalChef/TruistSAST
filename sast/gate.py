#!/usr/bin/env python3
"""Stage 3: enforce the security gate from the triaged summary.

Reads reports/sast-summary.json (produced by the Claude triage/report step),
validates it against sast/schema/sast-summary.schema.json, decides pass/fail, writes
the `gate` block back into the summary, optionally posts a GitLab MR comment, and
exits non-zero when the gate fails so the pipeline blocks the merge.

Gate rule:
  * A finding blocks if severity >= fail_on AND status is "confirmed" or "new".
  * If scanner_severity_floor is set, a "needs_review" finding (a scanner high/critical
    that Claude suppressed) at/above fail_on ALSO blocks — the LLM cannot silently
    clear a high-severity scanner hit; a human must.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.request
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required: pip install pyyaml")

REPO_ROOT = Path(os.environ.get("SAST_REPO_ROOT", ".")).resolve()
SUMMARY = REPO_ROOT / "reports" / "sast-summary.json"
SCHEMA = Path(__file__).parent / "schema" / "sast-summary.schema.json"
CONFIG = Path(__file__).parent / "config.yml"

ORDER = ["info", "low", "medium", "high", "critical"]


def validate(summary: dict) -> None:
    try:
        import jsonschema
    except ImportError:
        print("[gate] jsonschema not installed; skipping schema validation", file=sys.stderr)
        return
    schema = json.loads(SCHEMA.read_text())
    jsonschema.validate(summary, schema)
    print("[gate] summary validated against schema")


def post_mr_comment(body: str) -> None:
    """Best-effort GitLab MR note. Needs CI_API_V4_URL, CI_PROJECT_ID,
    CI_MERGE_REQUEST_IID, and a token in GITLAB_TOKEN / CI_JOB_TOKEN."""
    api = os.environ.get("CI_API_V4_URL")
    project = os.environ.get("CI_PROJECT_ID")
    mr_iid = os.environ.get("CI_MERGE_REQUEST_IID")
    token = os.environ.get("GITLAB_TOKEN") or os.environ.get("CI_JOB_TOKEN")
    if not all([api, project, mr_iid, token]):
        print("[gate] MR comment skipped (not an MR pipeline or missing token)", file=sys.stderr)
        return
    url = f"{api}/projects/{project}/merge_requests/{mr_iid}/notes"
    data = json.dumps({"body": body}).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/json", "PRIVATE-TOKEN": token,
    })
    try:
        urllib.request.urlopen(req, timeout=15)
        print("[gate] posted MR comment")
    except Exception as exc:
        print(f"[gate] MR comment failed: {exc}", file=sys.stderr)


def md_cell(value) -> str:
    """Sanitize untrusted free-text for inline use in a markdown table cell:
    strip pipes/backticks and collapse newlines so a finding's text cannot
    corrupt the table or break out of a code span."""
    s = "" if value is None else str(value)
    return s.replace("|", "\\|").replace("`", "'").replace("\r", " ").replace("\n", " ")


def render_comment(summary: dict, passed: bool, blocking: list[str]) -> str:
    t = summary["totals"]["by_severity"]
    s = summary["totals"]["by_status"]
    b = summary["totals"].get("by_baseline", {})
    oracle_n = summary["totals"].get("oracle_validated", 0)
    icon = "✅" if passed else "🚫"
    lines = [
        f"## {icon} SAST {'passed' if passed else 'FAILED'} — scanners + LLM analysis + oracle validation",
        "",
        f"**Scope:** `{summary['scan']['scope']}` · **Commit:** `{summary['scan']['commit'][:12]}`"
        f" · **Model:** `{summary['scan'].get('triage_model', 'n/a')}`",
        "",
        f"| crit | high | med | low | info | confirmed | 🔬 oracle | suppressed | new | needs review |",
        f"|---|---|---|---|---|---|---|---|---|---|",
        f"| {t.get('critical',0)} | {t.get('high',0)} | {t.get('medium',0)} | "
        f"{t.get('low',0)} | {t.get('info',0)} | {s.get('confirmed',0)} | {oracle_n} | "
        f"{s.get('suppressed',0)} | {s.get('new',0)} | {s.get('needs_review',0)} |",
        "",
        f"_Baseline: {b.get('introduced',0)} introduced · {b.get('preexisting',0)} preexisting · "
        f"{b.get('waived',0)} waived · gate blocks on `{summary.get('gate',{}).get('block_on','all')}`_",
        "",
    ]
    diags = summary.get("diagnostics", [])
    if diags:
        lines.append(f"> ⚠️ **{len(diags)} operational diagnostic(s)** during this run "
                     f"(build/tool/parse issues) — see `reports/sast-report.md`. Results may be incomplete.")
        lines.append("")
    imps = summary.get("improvements", [])
    if imps:
        lines.append(f"> 🔧 **{len(imps)} improvement suggestion(s)** for the agents/config — "
                     f"see `reports/improvements.json`.")
        lines.append("")
    if blocking:
        lines.append(f"**Blocking findings ({len(blocking)}):**")
        by_id = {f["id"]: f for f in summary["findings"]}
        for fid in blocking[:25]:
            f = by_id.get(fid, {})
            loc = f.get("location", {})
            proven = "🔬 " if (f.get("oracle") or {}).get("validated") else ""
            conf = f.get("confidence_score")
            conf_s = f" · conf {conf}" if conf is not None else ""
            remediation = (f.get("claude_verdict") or {}).get("remediation") or f.get("title", "")
            lines.append(
                f"- {proven}`{md_cell(f.get('severity','?'))}` **{md_cell(f.get('rule_id','?'))}** "
                f"({md_cell(', '.join(f.get('cwe', [])) or 'no CWE')}) — "
                f"`{md_cell(loc.get('file','?'))}:{md_cell(loc.get('start_line','?'))}`{conf_s} — "
                f"{md_cell(remediation)}")
    else:
        lines.append("No findings at or above the gate threshold.")
    lines.append("")
    lines.append("_Full detail: `reports/sast-report.sarif` · contract: `reports/sast-summary.json`_")
    return "\n".join(lines)


def main() -> int:
    if not SUMMARY.exists():
        print(f"[gate] {SUMMARY} not found — triage step did not run", file=sys.stderr)
        return 2
    summary = json.loads(SUMMARY.read_text())
    validate(summary)

    cfg = yaml.safe_load(CONFIG.read_text())
    fail_on = os.environ.get("SAST_FAIL_ON", cfg.get("fail_on", "high"))
    floor = cfg.get("scanner_severity_floor", True)
    require_oracle = bool((cfg.get("oracle") or {}).get("require_for_block", False))
    block_on = os.environ.get("SAST_BLOCK_ON", cfg.get("block_on", "all"))

    # Validate config-derived enums before use: an unvalidated fail_on raises a
    # misattributed ValueError in ORDER.index, and an unvalidated block_on
    # silently falls through to block-on-all while being written to the summary.
    if fail_on not in ORDER:
        print(f"[gate] config error: SAST_FAIL_ON/fail_on={fail_on!r} not in {ORDER}",
              file=sys.stderr)
        return 3
    if block_on not in ("all", "introduced"):
        print(f"[gate] config error: SAST_BLOCK_ON/block_on={block_on!r} "
              f"not in {{'all', 'introduced'}}", file=sys.stderr)
        return 3
    threshold = ORDER.index(fail_on)

    blocking = []
    for f in summary.get("findings", []):
        if ORDER.index(f["severity"]) < threshold:
            continue
        # block_on=introduced → only fail on findings new since the baseline (None = baseline off → block)
        if block_on == "introduced" and f.get("baseline_status") not in ("introduced", None):
            continue
        oracle_ok = bool((f.get("oracle") or {}).get("validated"))
        if f["status"] in ("confirmed", "new"):
            if require_oracle and not oracle_ok:
                continue   # under this policy only oracle-proven findings block
            blocking.append(f["id"])
        elif f["status"] == "needs_review" and floor:
            blocking.append(f["id"])   # human must look regardless of oracle policy

    passed = not blocking
    summary["gate"] = {"fail_on": fail_on, "require_oracle_for_block": require_oracle,
                       "block_on": block_on, "passed": passed, "blocking_finding_ids": blocking}
    SUMMARY.write_text(json.dumps(summary, indent=2))

    comment = render_comment(summary, passed, blocking)
    print(comment)
    post_mr_comment(comment)

    if not passed:
        print(f"[gate] FAILED: {len(blocking)} finding(s) at/above '{fail_on}'", file=sys.stderr)
        return 1
    print(f"[gate] PASSED at threshold '{fail_on}'")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
