#!/usr/bin/env python3
"""Run the deterministic SAST scanner layer and emit per-tool SARIF.

This is stage 1 of the hybrid pipeline. It computes the scan scope (MR diff vs
full repo), runs each enabled-and-present scanner over the relevant file subset,
and normalizes every tool's output to SARIF 2.1.0 under reports/raw/<tool>.sarif.

Claude triage (stage 2) and the gate (stage 3) operate on the merged output, not
on this script's stdout. Nothing is silently dropped: a scanner that is disabled,
missing, errors, or has no in-scope files is recorded in reports/scan-meta.json
with an explicit status.

Dependencies: stdlib + PyYAML. Scanner binaries are optional — a missing binary is
a "skipped" status, not a failure.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required: pip install pyyaml")

REPO_ROOT = Path(os.environ.get("SAST_REPO_ROOT", ".")).resolve()
RAW_DIR = REPO_ROOT / "reports" / "raw"
META_PATH = REPO_ROOT / "reports" / "scan-meta.json"

C_CPP_EXT = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"}
PY_EXT = {".py"}
JS_TS_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}


def load_config(path: Path) -> dict:
    with open(path) as fh:
        return yaml.safe_load(fh)


def changed_files(base: str, head: str, diagnostics: list | None = None) -> list[str]:
    """Files changed between base and head (added/modified/copied/renamed).

    Prefers the symmetric-difference (3-dot) diff. On failure (e.g. a shallow
    clone with no common history) it falls back to an explicit merge-base diff
    rather than `git diff base`, which would compare the base against the working
    tree and silently broaden scope. The fallback is recorded as a diagnostic.
    """
    try:
        out = subprocess.run(
            ["git", "diff", "--name-only", "--diff-filter=ACMR", f"{base}...{head}"],
            cwd=REPO_ROOT, capture_output=True, text=True, check=True,
        ).stdout
    except subprocess.CalledProcessError:
        # 3-dot diff failed (base may be unrelated or history shallow).
        # Prefer an explicit merge-base diff so scope stays the symmetric diff;
        # only if that also fails do we compare against base directly.
        mb = subprocess.run(
            ["git", "merge-base", base, head],
            cwd=REPO_ROOT, capture_output=True, text=True, check=False,
        )
        if mb.returncode == 0 and mb.stdout.strip():
            merge_base = mb.stdout.strip()
            out = subprocess.run(
                ["git", "diff", "--name-only", "--diff-filter=ACMR", merge_base, head],
                cwd=REPO_ROOT, capture_output=True, text=True, check=False,
            ).stdout
            if diagnostics is not None:
                diagnostics.append({
                    "code": "diff-fallback-merge-base",
                    "message": (f"3-dot diff {base}...{head} failed; fell back to "
                                f"`git diff {merge_base} {head}` (merge-base)."),
                })
        else:
            out = subprocess.run(
                ["git", "diff", "--name-only", "--diff-filter=ACMR", base],
                cwd=REPO_ROOT, capture_output=True, text=True, check=False,
            ).stdout
            if diagnostics is not None:
                diagnostics.append({
                    "code": "diff-scope-degraded",
                    "message": (f"3-dot diff and merge-base both failed for {base}...{head}; "
                                f"fell back to `git diff {base}` against the working tree — "
                                f"scope may be broader than the merge request diff."),
                })
    return [f for f in out.splitlines() if (REPO_ROOT / f).is_file()]


def excluded(path: str, patterns: list[str]) -> bool:
    from fnmatch import fnmatch
    return any(fnmatch(path, p) or fnmatch(path, p.rstrip("/*") + "/*") for p in patterns)


def collect_targets(cfg: dict, scope: str, base: str | None, head: str,
                    meta: dict | None = None) -> list[str]:
    excludes = cfg.get("exclude_paths", [])
    diagnostics = meta.setdefault("diagnostics", []) if meta is not None else None
    if scope == "diff" and not base:
        # No base to diff against; we can only scan the full tree. Relabel the
        # scope so the reported scope matches what we actually scanned.
        if meta is not None:
            meta["scope"] = "full"
        if diagnostics is not None:
            diagnostics.append({
                "code": "diff-scope-no-base",
                "message": ("scope=diff requested but no base SHA was provided; "
                            "falling back to a full-tree scan and relabeling scope as 'full'."),
            })
        scope = "full"
    if scope == "diff" and base:
        files = [f for f in changed_files(base, head, diagnostics) if not excluded(f, excludes)]
    else:
        files = []
        for root in cfg.get("target_paths", ["."]):
            for p in (REPO_ROOT / root).rglob("*"):
                if p.is_file():
                    rel = str(p.relative_to(REPO_ROOT))
                    if not excluded(rel, excludes):
                        files.append(rel)
    return files


def by_ext(files: list[str], exts: set[str]) -> list[str]:
    return [f for f in files if Path(f).suffix.lower() in exts]


def _result_uri(res: dict) -> str | None:
    """Best-effort artifact file URI for a SARIF result."""
    for loc in res.get("locations", []) or []:
        uri = (((loc.get("physicalLocation") or {}).get("artifactLocation") or {})
               .get("uri"))
        if uri:
            return uri
    return None


def filter_sarif_scope(data: dict, cfg: dict, files: list[str], scope: str) -> dict:
    """Post-filter a SARIF log so its results honor exclude_paths and (on diff
    scope) the in-scope `files` list — for scanners that always scan the whole
    tree (gitleaks, trivy) and so cannot be told the scope up front.

    File URIs are normalized relative to REPO_ROOT before comparison; results
    whose URI cannot be resolved to a path are kept (fail-open) rather than
    dropped, to avoid hiding findings on parse quirks.
    """
    excludes = cfg.get("exclude_paths", [])
    in_scope = set(files) if scope == "diff" else None

    def keep(res: dict) -> bool:
        uri = _result_uri(res)
        if not uri:
            return True
        # Normalize file:// and absolute paths to a repo-relative path.
        rel = uri
        if rel.startswith("file://"):
            rel = rel[len("file://"):]
        try:
            p = Path(rel)
            if p.is_absolute():
                rel = str(p.relative_to(REPO_ROOT))
        except ValueError:
            return True  # outside the repo / unresolvable — keep it
        if excluded(rel, excludes):
            return False
        if in_scope is not None and rel not in in_scope:
            return False
        return True

    for run_obj in data.get("runs", []) or []:
        results = run_obj.get("results")
        if isinstance(results, list):
            run_obj["results"] = [r for r in results if keep(r)]
    return data


def have(binary: str) -> bool:
    return shutil.which(binary) is not None


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, **kw)


# --------------------------------------------------------------------------- #
# Minimal SARIF construction for tools without native SARIF output.
# --------------------------------------------------------------------------- #
def sarif_log(tool_name: str, results: list[dict], version: str | None = None) -> dict:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": tool_name, "version": version or "unknown",
                                "informationUri": "https://example.invalid"}},
            "results": results,
        }],
    }


def result(rule_id: str, level: str, message: str, file: str,
           line: int | None, cwe: list[str] | None = None,
           security_severity: str | None = None) -> dict:
    props = {}
    if cwe:
        props["cwe"] = cwe
    if security_severity:
        props["security-severity"] = security_severity
    region = {"startLine": line} if line else {"startLine": 1}
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": file},
            "region": region,
        }}],
        "properties": props,
    }


# --------------------------------------------------------------------------- #
# Per-scanner runners. Each returns (status, version, sarif_dict_or_None).
# --------------------------------------------------------------------------- #
def write_sarif(tool: str, data: dict) -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    (RAW_DIR / f"{tool}.sarif").write_text(json.dumps(data, indent=2))


def tool_version(binary: str, flag: str = "--version") -> str | None:
    if not have(binary):
        return None
    cp = run([binary, flag])
    return (cp.stdout or cp.stderr).strip().splitlines()[0] if (cp.stdout or cp.stderr) else None


def run_semgrep(cfg, files, scope) -> tuple[str, str | None, dict | None]:
    if not have("semgrep"):
        return "skipped", None, None
    args = ["semgrep", "scan", "--sarif", "--quiet", "--error", "--timeout", "120"]
    for c in cfg["scanners"]["semgrep"].get("configs", []):
        args += ["--config", c]
    # `files` is already exclude-filtered (and, on full scope, the full
    # exclude-filtered tree) so passing it honors exclude_paths in both scopes.
    if not files:
        return "skipped", None, None
    args += files
    cp = run(args)
    try:
        data = json.loads(cp.stdout)
    except json.JSONDecodeError:
        return "error", None, None
    write_sarif("semgrep", data)
    return "ran", tool_version("semgrep"), data


def run_gitleaks(cfg, files, scope) -> tuple[str, str | None, dict | None]:
    if not have("gitleaks"):
        return "skipped", None, None
    out = RAW_DIR / "gitleaks.sarif"
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    # `gitleaks dir` scans the working tree; `detect` scans git history.
    run(["gitleaks", "dir", str(REPO_ROOT), "--report-format", "sarif",
         "--report-path", str(out), "--no-banner", "--exit-code", "0"])
    if out.exists():
        # gitleaks always scans the whole tree; post-filter so its results
        # honor exclude_paths and (on diff scope) the in-scope file list.
        data = filter_sarif_scope(json.loads(out.read_text()), cfg, files, scope)
        out.write_text(json.dumps(data, indent=2))
        return "ran", tool_version("gitleaks"), data
    return "error", None, None


def run_flawfinder(cfg, files, scope) -> tuple[str, str | None, dict | None]:
    cfiles = by_ext(files, C_CPP_EXT)
    if not have("flawfinder"):
        return "skipped", None, None
    if not cfiles:
        return "skipped", None, None
    args = ["flawfinder", "--sarif", "--minlevel",
            str(cfg["scanners"]["flawfinder"].get("min_level", 1))]
    # `files` is exclude-filtered in both scopes, so honor exclude_paths.
    args += cfiles
    cp = run(args)
    try:
        data = json.loads(cp.stdout)
    except json.JSONDecodeError:
        return "error", None, None
    write_sarif("flawfinder", data)
    return "ran", tool_version("flawfinder"), data


def run_cppcheck(cfg, files, scope) -> tuple[str, str | None, dict | None]:
    cfiles = by_ext(files, C_CPP_EXT)
    if not have("cppcheck"):
        return "skipped", None, None
    # `files` is exclude-filtered in both scopes, so passing the C subset honors
    # exclude_paths even on full scope.
    targets = cfiles
    if not cfiles:
        return "skipped", None, None
    args = ["cppcheck", f"--enable={cfg['scanners']['cppcheck'].get('enable', 'all')}",
            "--inconclusive", "--xml", "--xml-version=2", *targets]
    cp = run(args)  # cppcheck writes XML to stderr
    sev_map = {"error": "error", "warning": "warning", "style": "note",
               "performance": "note", "portability": "note", "information": "note"}
    results = []
    try:
        root = ET.fromstring(cp.stderr) if cp.stderr.strip().startswith("<") else None
    except ET.ParseError:
        root = None
    if root is not None:
        for err in root.iter("error"):
            loc = err.find("location")
            file = loc.get("file") if loc is not None else ""
            line = int(loc.get("line")) if loc is not None and loc.get("line") else None
            cwe = [f"CWE-{err.get('cwe')}"] if err.get("cwe") else None
            results.append(result(
                err.get("id", "cppcheck"),
                sev_map.get(err.get("severity", "warning"), "warning"),
                err.get("msg", ""), file, line, cwe=cwe))
    data = sarif_log("cppcheck", results, tool_version("cppcheck"))
    write_sarif("cppcheck", data)
    return "ran", tool_version("cppcheck"), data


CLANG_RE = re.compile(r"^(.*?):(\d+):(\d+):\s+(warning|error):\s+(.*?)\s+\[(.*?)\]\s*$")


def run_clang_tidy(cfg, files, scope) -> tuple[str, str | None, dict | None]:
    cfiles = by_ext(files, C_CPP_EXT) if scope == "diff" else \
        [f for f in collect_all_c(cfg)]
    if not have("clang-tidy"):
        return "skipped", None, None
    if not cfiles:
        return "skipped", None, None
    checks = cfg["scanners"]["clang_tidy"].get("checks", "clang-analyzer-*,bugprone-*,cert-*")
    results = []
    for f in cfiles:
        # best-effort: no compile DB; pass a permissive std after `--`
        cp = run(["clang-tidy", f, f"--checks={checks}", "--quiet", "--",
                  "-std=c11", "-I."])
        for ln in (cp.stdout or "").splitlines():
            m = CLANG_RE.match(ln)
            if m:
                file, line, _col, lvl, msg, check = m.groups()
                results.append(result(check, "warning" if lvl == "warning" else "error",
                                      msg, file, int(line)))
    data = sarif_log("clang-tidy", results, tool_version("clang-tidy"))
    write_sarif("clang-tidy", data)
    return "ran", tool_version("clang-tidy"), data


def collect_all_c(cfg) -> list[str]:
    excludes = cfg.get("exclude_paths", [])
    out = []
    for root in cfg.get("target_paths", ["."]):
        for p in (REPO_ROOT / root).rglob("*"):
            if p.is_file() and p.suffix.lower() in C_CPP_EXT:
                rel = str(p.relative_to(REPO_ROOT))
                if not excluded(rel, excludes):
                    out.append(rel)
    return out


def run_bandit(cfg, files, scope) -> tuple[str, str | None, dict | None]:
    pyfiles = by_ext(files, PY_EXT)
    if not have("bandit"):
        return "skipped", None, None
    # `files` is exclude-filtered in both scopes, so passing the Python subset
    # honors exclude_paths even on full scope.
    targets = pyfiles
    if not pyfiles:
        return "skipped", None, None
    # Prefer SARIF (needs bandit-sarif-formatter); fall back to JSON->SARIF.
    out = RAW_DIR / "bandit.sarif"
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    cp = run(["bandit", "-r", *targets, "-f", "sarif", "-o", str(out)])
    if out.exists() and out.read_text().strip():
        return "ran", tool_version("bandit"), json.loads(out.read_text())
    # JSON fallback
    cp = run(["bandit", "-r", *targets, "-f", "json"])
    try:
        raw = json.loads(cp.stdout)
    except json.JSONDecodeError:
        return "error", None, None
    sev_map = {"LOW": "note", "MEDIUM": "warning", "HIGH": "error"}
    results = [result(r.get("test_id", "bandit"),
                      sev_map.get(r.get("issue_severity", "MEDIUM"), "warning"),
                      r.get("issue_text", ""), r.get("filename", ""),
                      r.get("line_number"),
                      cwe=[f"CWE-{r['issue_cwe']['id']}"] if r.get("issue_cwe") else None)
               for r in raw.get("results", [])]
    data = sarif_log("bandit", results, tool_version("bandit"))
    write_sarif("bandit", data)
    return "ran", tool_version("bandit"), data


def run_trivy(cfg, files, scope) -> tuple[str, str | None, dict | None]:
    if not have("trivy"):
        return "skipped", None, None
    out = RAW_DIR / "trivy.sarif"
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    scanners = cfg["scanners"]["trivy"].get("scanners", "vuln,secret,misconfig")
    run(["trivy", "fs", "--quiet", "--format", "sarif", "--scanners", scanners,
         "--output", str(out), str(REPO_ROOT)])
    if out.exists():
        # trivy always scans the whole tree; post-filter so its results honor
        # exclude_paths and (on diff scope) the in-scope file list.
        data = filter_sarif_scope(json.loads(out.read_text()), cfg, files, scope)
        out.write_text(json.dumps(data, indent=2))
        return "ran", tool_version("trivy"), data
    return "error", None, None


SCANNERS = {
    "semgrep": run_semgrep,
    "gitleaks": run_gitleaks,
    "flawfinder": run_flawfinder,
    "cppcheck": run_cppcheck,
    "clang_tidy": run_clang_tidy,
    "bandit": run_bandit,
    "trivy": run_trivy,
}


def main() -> int:
    ap = argparse.ArgumentParser(description="Run the SAST scanner layer.")
    ap.add_argument("--scope", choices=["diff", "full"], default=os.environ.get("SAST_SCOPE", "full"))
    ap.add_argument("--base", default=os.environ.get("SAST_BASE_SHA"))
    ap.add_argument("--head", default=os.environ.get("SAST_HEAD_SHA", "HEAD"))
    ap.add_argument("--config", default=str(Path(__file__).parent / "config.yml"))
    args = ap.parse_args()

    cfg = load_config(Path(args.config))
    meta = {"scope": args.scope, "base": args.base, "head": args.head,
            "tools": [], "diagnostics": []}
    files = collect_targets(cfg, args.scope, args.base, args.head, meta)
    # collect_targets may relabel scope (e.g. diff with no base → full).
    effective_scope = meta["scope"]
    print(f"[orchestrate] scope={effective_scope} in-scope files={len(files)}", file=sys.stderr)

    for key, runner in SCANNERS.items():
        if not cfg["scanners"].get(key, {}).get("enabled", False):
            meta["tools"].append({"name": key, "status": "disabled", "version": None})
            continue
        try:
            status, version, _ = runner(cfg, files, effective_scope)
        except Exception as exc:  # never let one scanner abort the whole run
            print(f"[orchestrate] {key} errored: {exc}", file=sys.stderr)
            status, version = "error", None
        meta["tools"].append({"name": key, "status": status, "version": version})
        print(f"[orchestrate] {key}: {status}", file=sys.stderr)

    META_PATH.parent.mkdir(parents=True, exist_ok=True)
    META_PATH.write_text(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
