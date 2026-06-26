#!/usr/bin/env python3
"""Patch stage — the AIxCC patch pipeline: RCA -> generate -> validate -> LLM-judge -> reflect/retry.

Opt-in (config `patching.enabled`). Runs over confirmed/new findings (optionally only oracle-validated
ones), and for each produces an ADVISORY unified-diff fix written to reports/patches/<id>.diff plus a
`patch` object on the finding. It NEVER applies the patch to the repo — patches are for human review.

Design follows the verified research:
  * RCA is a SEPARATE agent from generation (SoK: 4 CRSs treat them as distinct sub-problems).
  * The dominant failure mode — patches that suppress the symptom (broad try/catch), fix only the
    crashing path, or remove functionality (38–46% of auto-validated AIxCC patches were still wrong) —
    is guarded by (a) an adversarial LLM-as-Judge and (b) a deterministic only-source-modified check.
  * On rejection, a reflection retry feeds the failure back ("consider 3 hypotheses…", per RoboDuck).

Decoupled from triage via a `ctx` dict (load_prompt + read tools/impls + paths); uses the shared engine.
"""
from __future__ import annotations

import json
import re

import engine

ORDER = ["info", "low", "medium", "high", "critical"]
# Paths a security patch must NOT touch — editing them to pass validation is gaming, not fixing.
# harness/fuzz/spec/__tests__/conftest are anchored to DIRECTORY segments (trailing /) so genuine
# source like fuzz.c, harness_util.c, spec_parser.c, conftest.py is NOT misclassified as non-source.
NON_SOURCE_RE = re.compile(
    r"(^|/)tests?/|(^|/)(harness|fuzz|spec|__tests__|conftest)/|(^|/)conftest\.py$"
    r"|_test\.|\.test\.|/fixtures?/"
    r"|(^|/)(Makefile|CMakeLists\.txt|build\.gradle|build\.gradle\.kts|settings\.gradle|gradlew"
    r"|pom\.xml|package\.json|package-lock\.json|yarn\.lock|setup\.py|pyproject\.toml|poetry\.lock"
    r"|Cargo\.toml|Cargo\.lock|go\.mod|go\.sum|Dockerfile|BUILD\.bazel|meson\.build)$"
    r"|\.cmake$",
    re.I)


def _sev_idx(s):
    return ORDER.index(s) if s in ORDER else 1


def _diff_files(diff):
    """Files a unified diff modifies, from its `+++` headers.

    The greedy capture can fold a trailing `\\t<timestamp>` or ` (revision N)`/` (working copy)`
    suffix (git/svn diff metadata) into the path, so strip those before using it.
    """
    out = []
    for line in (diff or "").splitlines():
        m = re.match(r"^\+\+\+ (?:[ab]/)?(.+)$", line)
        if m:
            p = m.group(1)
            p = p.split("\t", 1)[0]                       # drop trailing tab + timestamp
            p = re.sub(r" \((?:revision \d+|working copy)\)$", "", p)
            p = p.strip()
            if p and p != "/dev/null":
                out.append(p)
    return out


def _is_non_source(path, fault_file=None):
    """Whether `path` is a non-source (gaming-prone) file. The RCA's fault_location.file is
    always treated as legitimate source even if its name would otherwise match NON_SOURCE_RE."""
    if fault_file and (path == fault_file or path.endswith("/" + fault_file)
                       or fault_file.endswith("/" + path)):
        return False
    return bool(NON_SOURCE_RE.search(path))


def _only_source_modified(diff, fault_file=None):
    files = _diff_files(diff)
    if not files:
        return None
    return not any(_is_non_source(f, fault_file) for f in files)


def _brief(f):
    d = {k: f.get(k) for k in ("id", "tool", "rule_id", "title", "cwe", "category", "severity", "location", "message")}
    d["verifier"] = f.get("claude_verdict")
    d["oracle"] = f.get("oracle")
    return json.dumps(d, indent=2, default=str)


def _patch_one(client, model, f, ctx, max_attempts):
    fid = f["id"]
    load, tools, impls = ctx["load_prompt"], ctx["read_tools"], ctx["read_impls"]
    diags = []
    patch = {"status": "not_attempted", "root_cause": None, "fault_location": None, "strategy": None,
             "diff": None, "diff_path": None, "validation": None, "judge": None, "attempts": 0,
             "diagnostics": diags}

    # 1. Root-cause analysis (separate from patch synthesis)
    rca = engine.extract_json(engine.run_agent(
        client, model, load("root_cause_analyzer"),
        "Analyze the root cause of this confirmed finding.\n\n" + _brief(f), tools, impls,
        label=f"rca:{fid}")) or {}
    if not rca.get("root_cause"):
        diags.append({"type": "rca_failed", "detail": "root_cause_analyzer returned no root cause"})
        return patch
    patch["root_cause"] = rca.get("root_cause")
    patch["fault_location"] = rca.get("fault_location") if isinstance(rca.get("fault_location"), dict) else None
    patch["strategy"] = rca.get("strategy")

    feedback = ""
    for attempt in range(1, max_attempts + 1):
        patch["attempts"] = attempt
        gen_user = ("Write a minimal, root-cause, behavior-preserving fix.\n\nFINDING:\n" + _brief(f)
                    + "\n\nROOT-CAUSE ANALYSIS:\n" + json.dumps(rca, indent=2, default=str)
                    + (("\n\nREFLECTION (previous attempt failed):\n" + feedback) if feedback else ""))
        gen = engine.extract_json(engine.run_agent(client, model, load("patch_generator"), gen_user,
                                                   tools, impls, label=f"patch:{fid}")) or {}
        diff = gen.get("diff")
        if not diff:
            diags.append({"type": "no_diff", "detail": f"attempt {attempt}: generator returned no diff"})
            feedback = "The previous attempt returned no usable diff. Read the exact lines and emit a valid unified diff."
            continue
        patch["strategy"] = gen.get("strategy") or patch["strategy"]
        patch["diff"] = diff
        fault_file = (patch.get("fault_location") or {}).get("file")
        only_src = _only_source_modified(diff, fault_file)
        # Cross-check the generator's self-reported files_modified (if any) against NON_SOURCE_RE too.
        gen_files = gen.get("files_modified")
        if isinstance(gen_files, list) and only_src is True \
                and any(_is_non_source(str(p), fault_file) for p in gen_files):
            only_src = False

        # 2. Deterministic re-validation. only_source_modified always runs (hermetic). compile + PoV
        #    re-run requires a configured build and an existing PoV; otherwise we stay at static_only
        #    and lean on the judge (exactly the LLM-as-Judge fallback 3 AIxCC teams used).
        patch["validation"] = {"method": "static_only", "only_source_modified": only_src,
                               "compiles": None, "pov_neutralized": None, "tests_pass": None, "signal": None}

        # 3. LLM-as-Judge (adversarial: catch symptom-suppression that passes automated checks)
        judge = engine.extract_json(engine.run_agent(
            client, model, load("patch_validator"),
            "Judge this proposed patch. Be adversarial about symptom-suppression.\n\nFINDING:\n" + _brief(f)
            + "\n\nROOT-CAUSE ANALYSIS:\n" + json.dumps(rca, indent=2, default=str)
            + "\n\nPROPOSED PATCH (unified diff):\n```diff\n" + diff + "\n```", tools, impls,
            label=f"judge:{fid}")) or {}
        patch["judge"] = {k: judge.get(k) for k in
                          ("verdict", "addresses_root_cause", "preserves_behavior", "superficial", "reasoning")}

        # only_src None means the diff was unparseable (no +++ headers): we cannot verify the
        # anti-gaming property, so fail CLOSED rather than accepting on the judge alone.
        if only_src is None:
            diags.append({"type": "unverifiable_diff",
                          "detail": f"attempt {attempt}: could not parse diff headers to verify only-source-modified"})
        accepted = (judge.get("verdict") == "accept" and not judge.get("superficial") and only_src is True)
        if accepted:
            try:
                pdir = ctx["reports"] / "patches"
                pdir.mkdir(parents=True, exist_ok=True)
                (pdir / f"{fid}.diff").write_text(diff)
                patch["diff_path"] = f"reports/patches/{fid}.diff"
            except OSError as e:
                diags.append({"type": "write_failed", "detail": str(e)})
            # Deterministic recompile + PoV re-validation is NOT implemented in this batch, so an
            # accepted patch is 'proposed' (the schema's 'validated' enum is reserved for the future).
            patch["status"] = "proposed"
            return patch

        reason = judge.get("reasoning") or ("modified non-source files" if only_src is False
                                            else "unverifiable diff (no parseable headers)" if only_src is None
                                            else "rejected by judge")
        feedback = (f"Your previous patch was REJECTED (verdict={judge.get('verdict')}, "
                    f"superficial={judge.get('superficial')}, only_source_modified={only_src}). "
                    f"Reason: {reason}. State 3 hypotheses for why it failed, then write a DIFFERENT patch "
                    f"that fixes the root cause — no symptom-suppression, no non-source edits.")
    patch["status"] = "rejected"
    return patch


def run(client, model, findings, cfg, ctx):
    """Patch eligible findings in place (adds f['patch']). Returns (proposed, validated) counts.

    Deterministic recompile + PoV re-validation is not yet implemented, so accepted patches are
    'proposed' and the validated count is always 0 (the 'validated' status is reserved for later).
    """
    pcfg = cfg.get("patching", {})
    if client is None or not pcfg.get("enabled", False):
        return 0, 0
    min_sev = pcfg.get("min_severity", "high")
    require_oracle = pcfg.get("require_oracle", False)
    max_patches = pcfg.get("max_patches", 20)
    max_attempts = max(1, int(pcfg.get("max_attempts", 2)))

    eligible = [f for f in findings
                if f.get("status") in ("confirmed", "new")
                and _sev_idx(f.get("severity", "low")) >= _sev_idx(min_sev)
                and (not require_oracle or (f.get("oracle") or {}).get("validated"))]
    proposed = validated = 0
    for f in eligible[:max_patches]:
        f["patch"] = _patch_one(client, model, f, ctx, max_attempts)
        if f["patch"]["status"] == "proposed":
            proposed += 1
    return proposed, validated
