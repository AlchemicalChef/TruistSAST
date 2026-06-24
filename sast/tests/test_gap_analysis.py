import triage


def f(**kw):
    base = {"id": "x", "tool": "semgrep", "category": "injection", "severity": "high",
            "status": "confirmed", "prescore": 0.5, "corroborating_tools": ["semgrep"],
            "claude_verdict": None, "oracle": None}
    base.update(kw)
    return base


def test_overconfirmation_flagged_when_oracle_clean():
    findings = [f(id="a", category="memory_safety", status="confirmed",
                  oracle={"method": "static_only", "validated": False, "diagnostics": []})]
    imps = triage.analyze_gaps(findings, [], {})
    hit = [i for i in imps if i["target"] == "memory_safety_auditor" and i["source"] == "engine"]
    assert hit, "expected an over-confirmation signal targeting the verifier"


def test_no_overconfirmation_when_oracle_had_an_operational_problem():
    # a build failure is NOT evidence the verifier over-confirmed — must not be flagged
    findings = [f(id="a", category="memory_safety", status="confirmed",
                  oracle={"method": "static_only", "validated": False,
                          "diagnostics": [{"type": "build_failed", "detail": "x"}]})]
    imps = triage.analyze_gaps(findings, [], {})
    assert not any(i["target"] == "memory_safety_auditor" and i["source"] == "engine" for i in imps)


def test_coverage_gap_for_llm_only_finding():
    findings = [f(id="a", tool="claude", status="new")]
    imps = triage.analyze_gaps(findings, [], {})
    assert any(i["target"] == "scanners" for i in imps)


def test_diagnostic_cluster_escalates_priority():
    diags = [{"stage": "oracle", "type": "build_failed", "detail": "x", "finding_id": None}] * 3
    imps = triage.analyze_gaps([], diags, {"gap_analysis": {"min_cluster": 2}})
    build = [i for i in imps if i["target"] == "build"]
    assert build and build[0]["priority"] == "high"


def test_diagnostic_cluster_below_threshold_not_flagged():
    diags = [{"stage": "oracle", "type": "build_failed", "detail": "x", "finding_id": None}]
    assert triage.analyze_gaps([], diags, {"gap_analysis": {"min_cluster": 2}}) == []


def test_prescreen_underrating_flagged():
    findings = [f(id="a", prescore=0.1, status="confirmed"), f(id="b", prescore=0.05, status="confirmed")]
    imps = triage.analyze_gaps(findings, [], {})
    assert any(i["target"] == "prescreener" for i in imps)


def test_panel_disagreement_flagged():
    findings = [f(id="a", status="needs_review", claude_verdict={"votes": [{}, {}]}),
                f(id="b", status="needs_review", claude_verdict={"votes": [{}, {}]})]
    imps = triage.analyze_gaps(findings, [], {})
    assert any(i["target"] == "panel" for i in imps)


def test_oracle_gaps_are_lifted():
    findings = [f(id="a", oracle={"method": "static_only", "validated": False, "diagnostics": [],
                  "gaps": [{"target": "vuln_triager", "gap": "g", "suggestion": "s"}]})]
    imps = triage.analyze_gaps(findings, [], {})
    assert any(i["source"] == "oracle" and i["target"] == "vuln_triager" for i in imps)


def test_clean_run_yields_no_engine_improvements():
    findings = [f(id="a", status="suppressed", prescore=0.2,
                  claude_verdict={"is_true_positive": False, "reasoning": "fp"})]
    imps = triage.analyze_gaps(findings, [], {})
    assert imps == []
