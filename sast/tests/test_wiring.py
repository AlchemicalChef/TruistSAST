"""Full ONLINE-flow wiring test.

The offline e2e proves the deterministic skeleton but short-circuits every agent handoff. This test
injects a mock LLM (a fake run_agent that returns role-appropriate JSON) and runs the real
triage.main() so every communication edge actually executes with live data:

  prescreen → escalate → verify → panel(second opinion) → oracle (carrying the verifier's claim)
  → oracle-gap → improvements → synthesis → schema-valid.
"""
import json
import sys

import triage


def _fake_run_agent(client, model, system, user, tools, impls, **kw):
    """Dispatch on the role's system prompt; return canned JSON. Capture the oracle's prompt."""
    if "cheap pre-filter" in system:
        return "[]"                                   # prescreener: no scores (high-sev escalates anyway)
    if "complement the deterministic scanners" in system:
        return "[]"                                   # semantic: no net-new
    if "C/C++ memory-safety expert" in system:        # the verifier confirms with a reachability claim
        return ('```json\n{"id": "f1", "is_true_positive": true, "confidence": "high", '
                '"severity": "high", "category": "memory_safety", "cwe": ["CWE-120"], '
                '"reasoning": "argv[1] reaches strcpy into buf[64] unbounded", '
                '"remediation": "use snprintf", '
                '"reachability": {"source": "argv[1]", "sink": "strcpy(buf, argv)", "reachable": true}}\n```')
    if "model-diverse second opinion" in system:      # panel agrees
        return '```json\n{"id": "f1", "is_true_positive": true, "confidence": "high", "reasoning": "agree"}\n```'
    if "deterministic oracle" in system:              # pov_validator: can't reproduce + flags a gap
        _fake_run_agent.oracle_prompt = user
        # method is deliberately OFF-ENUM ('bogus') to prove the engine clamps it to 'static_only'.
        return ('```json\n{"id": "f1", "validated": false, "method": "bogus", "signal": null, '
                '"command": "reports/pov/poc", "exit_code": 0, "notes": "ran clean; never triggered", '
                '"diagnostics": [], '
                '"gaps": [{"target": "memory_safety_auditor", "gap": "claimed argv->strcpy reachable but a '
                'bounds check on line 30 prevents it", "suggestion": "require no bounds check between source and sink"}]}\n```')
    if "Write a Semgrep rule" in system:              # variant: emit an empty rule (semgrep finds nothing)
        return "```yaml\nrules: []\n```"
    if "retrospective reviewer" in system:
        return "[]"
    # patch pipeline (only fires when patching.enabled)
    if "root-cause analyst" in system:
        return ('```json\n{"id": "f1", "root_cause": "argv[1] copied into buf[64] via strcpy, unbounded", '
                '"fault_location": {"file": "x.c", "line": 12, "function": "main"}, '
                '"strategy": "bound the copy with snprintf", "invariants_to_preserve": "short args unchanged", '
                '"confidence": "high"}\n```')
    if "senior engineer writing a security fix" in system:
        return ('```json\n{"id": "f1", "strategy": "snprintf", "files_modified": ["x.c"], '
                '"diff": "--- a/x.c\\n+++ b/x.c\\n@@ -11,3 +11,3 @@\\n-  strcpy(buf, argv[1]);\\n'
                '+  snprintf(buf, sizeof buf, \\"%s\\", argv[1]);\\n"}\n```')
    if "adversarial patch reviewer" in system:
        return ('```json\n{"id": "f1", "verdict": "accept", "addresses_root_cause": true, '
                '"preserves_behavior": true, "superficial": false, "reasoning": "bounds the copy at the fault site"}\n```')
    return ""


def test_full_online_flow(tmp_path, monkeypatch):
    monkeypatch.setattr(triage, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(triage, "R", tmp_path / "reports")
    monkeypatch.setattr(triage, "run_agent", _fake_run_agent)
    monkeypatch.setattr(triage, "make_client", lambda: object())   # non-None → "online"
    monkeypatch.setattr(triage, "_semgrep_scan", lambda rule_path: [])  # no semgrep in the test env
    monkeypatch.setattr(sys, "argv", ["triage.py"])
    (tmp_path / "reports").mkdir()

    finding = {"id": "f1", "tool": "cppcheck", "corroborating_tools": ["cppcheck", "flawfinder"],
               "rule_id": "FF1001", "title": "strcpy overflow", "cwe": ["CWE-120"],
               "category": "memory_safety", "severity": "high", "status": "needs_review",
               "prescore": None, "confidence_score": None, "baseline_status": None,
               "variant_of": None, "waiver": None, "fingerprint": "fp1",
               "location": {"file": "x.c", "start_line": 12, "end_line": 12, "snippet": "strcpy(b,a)"},
               "message": "strcpy", "claude_verdict": None, "oracle": None}
    (tmp_path / "reports" / "normalized-findings.json").write_text(json.dumps([finding]))
    (tmp_path / "reports" / "scan-meta.json").write_text(json.dumps(
        {"scope": "full", "base": None, "head": "HEAD", "tools": [{"name": "cppcheck", "status": "ran"}]}))

    assert triage.main() == 0
    s = json.loads((tmp_path / "reports" / "sast-summary.json").read_text())
    f = s["findings"][0]

    # verify verdict flowed into status
    assert f["status"] == "confirmed", f["status"]
    # panel ran and recorded both model votes
    votes = f["claude_verdict"]["votes"]
    assert votes and len(votes) == 2 and {v["model"] for v in votes}
    # oracle ran on the confirmed finding and its result is attached. The mock returned an OFF-ENUM
    # method ('bogus'); the engine must clamp it to 'static_only' rather than emit a non-schema value.
    assert f["oracle"]["method"] == "static_only"
    assert f["oracle"]["gaps"], "oracle gaps not preserved on the finding"
    # THE KEY WIRE: the verifier's claimed path reached the oracle's prompt
    assert "strcpy(buf, argv)" in _fake_run_agent.oracle_prompt
    assert "TRUE POSITIVE" in _fake_run_agent.oracle_prompt
    # confidence was computed from the verdict
    assert isinstance(f["confidence_score"], float)

    # improvements: BOTH the deterministic over-confirmation signal AND the lifted oracle gap,
    # each targeting the verifier — the full gap→improvement wire.
    imps = s["improvements"]
    assert any(i["source"] == "engine" and i["target"] == "memory_safety_auditor" for i in imps), imps
    assert any(i["source"] == "oracle" and i["target"] == "memory_safety_auditor" for i in imps), imps

    # clean run → no operational diagnostics
    assert s["diagnostics"] == []
    # artifacts written
    for name in ("sast-summary.json", "diagnostics.json", "improvements.json"):
        assert (tmp_path / "reports" / name).exists()

    # Real schema-conformance: validate the written summary against the JSON schema directly (don't
    # rely on validate_summary's internal import-skip). One off-enum value reaching here would fail.
    import jsonschema
    jsonschema.validate(s, json.loads(triage.SCHEMA.read_text()))


def test_patch_stage_in_full_flow(tmp_path, monkeypatch):
    """With patching enabled, a confirmed finding flows RCA->generate->judge and gets a proposed,
    source-only patch attached + written to reports/patches/, counted in totals — the full wire."""
    import engine
    import yaml
    monkeypatch.setattr(triage, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(triage, "R", tmp_path / "reports")
    monkeypatch.setattr(triage, "run_agent", _fake_run_agent)
    monkeypatch.setattr(engine, "run_agent", _fake_run_agent)   # patch.py calls engine.run_agent directly
    monkeypatch.setattr(triage, "make_client", lambda: object())
    monkeypatch.setattr(triage, "_semgrep_scan", lambda rp: [])
    cfg = yaml.safe_load(triage.CONFIG.read_text())
    cfg["patching"]["enabled"] = True
    cfgp = tmp_path / "config.yml"
    cfgp.write_text(yaml.safe_dump(cfg))
    monkeypatch.setattr(sys, "argv", ["triage.py", "--config", str(cfgp)])
    (tmp_path / "reports").mkdir()

    finding = {"id": "f1", "tool": "cppcheck", "corroborating_tools": ["cppcheck"], "rule_id": "FF1",
               "title": "strcpy overflow", "cwe": ["CWE-120"], "category": "memory_safety",
               "severity": "high", "status": "needs_review", "prescore": None, "confidence_score": None,
               "baseline_status": None, "variant_of": None, "waiver": None, "fingerprint": "fp1",
               "location": {"file": "x.c", "start_line": 12, "end_line": 12, "snippet": "strcpy(buf,argv[1])"},
               "message": "strcpy", "claude_verdict": None, "oracle": None}
    (tmp_path / "reports" / "normalized-findings.json").write_text(json.dumps([finding]))
    (tmp_path / "reports" / "scan-meta.json").write_text(json.dumps(
        {"scope": "full", "base": None, "head": "HEAD", "tools": [{"name": "cppcheck", "status": "ran"}]}))

    assert triage.main() == 0
    s = json.loads((tmp_path / "reports" / "sast-summary.json").read_text())
    f = s["findings"][0]
    assert f["status"] == "confirmed"
    p = f["patch"]
    assert p["status"] == "proposed", p
    assert p["root_cause"] and p["validation"]["only_source_modified"] is True
    assert p["judge"]["verdict"] == "accept"
    assert s["totals"]["patches_proposed"] == 1
    assert (tmp_path / "reports" / "patches" / "f1.diff").exists()


def test_llm_failure_degrades_not_aborts(tmp_path, monkeypatch):
    """A verifier whose LLM call fails must degrade that finding, record a diagnostic, and let the
    run finish (not crash). Exercises run_agent's REAL try/except by failing the Bedrock create."""
    import engine
    monkeypatch.setattr(triage, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(triage, "R", tmp_path / "reports")
    monkeypatch.setattr(triage, "make_client", lambda: object())
    monkeypatch.setattr(triage, "cache_load", lambda p: None)   # main() calls triage's bound name
    monkeypatch.setattr(sys, "argv", ["triage.py"])

    # run_agent lives in engine now; fail the Bedrock create so run_agent's degrade path is exercised
    def explode(client, kwargs):
        raise RuntimeError("throttled after retries")
    monkeypatch.setattr(engine, "_create_with_retry", explode)

    (tmp_path / "reports").mkdir()
    finding = {"id": "f2", "tool": "cppcheck", "corroborating_tools": ["cppcheck"], "rule_id": "r",
               "title": "t", "cwe": ["CWE-120"], "category": "memory_safety", "severity": "high",
               "status": "needs_review", "prescore": None, "confidence_score": None,
               "baseline_status": None, "variant_of": None, "waiver": None, "fingerprint": "fp2",
               "location": {"file": "y.c", "start_line": 1, "snippet": "s"}, "message": "m",
               "claude_verdict": None, "oracle": None}
    (tmp_path / "reports" / "normalized-findings.json").write_text(json.dumps([finding]))
    (tmp_path / "reports" / "scan-meta.json").write_text(json.dumps({"scope": "full", "base": None, "tools": []}))

    assert triage.main() == 0                          # the run completes despite the LLM failure
    s = json.loads((tmp_path / "reports" / "sast-summary.json").read_text())
    assert any(d["type"] == "agent_call_failed" for d in s["diagnostics"])   # failure surfaced
