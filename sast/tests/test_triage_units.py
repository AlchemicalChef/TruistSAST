import pytest

import triage


def base_f(**kw):
    f = {"severity": "high", "tool": "semgrep", "corroborating_tools": ["semgrep"],
         "prescore": 0.5, "claude_verdict": None, "oracle": None}
    f.update(kw)
    return f


# ---- confidence() -----------------------------------------------------------
def test_confidence_oracle_validated_dominates():
    f = base_f(claude_verdict={"confidence": "low"}, oracle={"validated": True})
    assert triage.confidence(f) == 0.99


def test_confidence_corroboration_bumps():
    one = base_f(claude_verdict={"confidence": "high"}, corroborating_tools=["a"])
    three = base_f(claude_verdict={"confidence": "high"}, corroborating_tools=["a", "b", "c"])
    assert triage.confidence(three) > triage.confidence(one)


def test_confidence_panel_agreement_bumps():
    f = base_f(claude_verdict={"confidence": "high",
                               "votes": [{"is_true_positive": True}, {"is_true_positive": True}]})
    assert triage.confidence(f) > 0.9


# ---- finalize_status() ------------------------------------------------------
def test_status_confirmed_for_true_positive():
    assert triage.finalize_status(base_f(tool="semgrep"), {"is_true_positive": True}, None, {}) == "confirmed"


def test_status_suppressed_for_low_sev_false_positive():
    f = base_f(severity="low", tool="bandit")
    assert triage.finalize_status(f, {"is_true_positive": False}, None, {"scanner_severity_floor": True}) == "suppressed"


def test_status_needs_review_when_scanner_high_fp_under_floor():
    f = base_f(severity="high", tool="cppcheck")
    assert triage.finalize_status(f, {"is_true_positive": False}, None, {"scanner_severity_floor": True}) == "needs_review"


def test_status_needs_review_on_panel_disagreement():
    f = base_f(severity="high", tool="semgrep")
    assert triage.finalize_status(f, {"is_true_positive": True}, False, {}) == "needs_review"


def test_status_new_for_claude_finding():
    assert triage.finalize_status(base_f(tool="claude"), {"is_true_positive": True}, None, {}) == "new"


def test_status_deferred_without_verdict():
    assert triage.finalize_status(base_f(), None, None, {}) == "deferred"


def test_absorb_verdict_trims_to_schema_and_lifts_reassessment():
    f = {"severity": "low", "category": "other", "cwe": [], "tool": "cppcheck"}
    triage.absorb_verdict(f, {"id": "x", "is_true_positive": True, "confidence": "high",
                              "severity": "critical", "category": "memory_safety", "cwe": ["CWE-787"],
                              "reasoning": "r", "reachability": {"sink": "s"}})
    # verifier reassessment is applied to the finding...
    assert f["severity"] == "critical" and f["category"] == "memory_safety" and f["cwe"] == ["CWE-787"]
    # ...and claude_verdict is trimmed to exactly the schema-allowed keys
    cv = f["claude_verdict"]
    assert set(cv) <= {"is_true_positive", "confidence", "reasoning", "remediation",
                       "exploitability", "reachability", "votes"}
    assert "id" not in cv and "severity" not in cv and "category" not in cv


def test_absorb_verdict_ignores_invalid_enums():
    f = {"severity": "high", "category": "injection", "cwe": ["CWE-89"], "tool": "semgrep"}
    triage.absorb_verdict(f, {"is_true_positive": True, "severity": "BOGUS", "category": "nope", "cwe": ["x"]})
    assert f["severity"] == "high" and f["category"] == "injection" and f["cwe"] == ["CWE-89"]


# ---- extract_json / _parse --------------------------------------------------
def test_extract_json_fenced_and_bare_and_none():
    assert triage.extract_json('noise ```json\n{"a": 1}\n``` tail') == {"a": 1}
    assert triage.extract_json('[1, 2, 3]') == [1, 2, 3]
    assert triage.extract_json("no json here") is None


def test_parse_records_diagnostic_on_bad_output():
    triage._DIAG.clear()
    assert triage._parse("not json at all", "verify", "fid-1") is None
    assert triage._DIAG and triage._DIAG[0]["type"] == "unparseable_response"
    assert triage._DIAG[0]["finding_id"] == "fid-1"


# ---- sandbox + diagnostics --------------------------------------------------
def test_safe_path_rejects_traversal():
    with pytest.raises(ValueError):
        triage._safe("../../etc/passwd")


def test_safe_path_rejects_sibling_prefix(monkeypatch, tmp_path):
    # A sibling dir that shares the repo-root path PREFIX (e.g. /repoX vs /repo) must NOT be allowed
    # in — the old str.startswith check let it through; the parents-based check rejects it.
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "repoX").mkdir()
    monkeypatch.setattr(triage, "REPO_ROOT", repo)
    with pytest.raises(ValueError):
        triage._safe("../repoX/secret")


def test_record_diag_shape():
    triage._DIAG.clear()
    triage.record_diag("oracle", "build_failed", "cmake exploded", "id1")
    d = triage._DIAG[0]
    assert d["stage"] == "oracle" and d["type"] == "build_failed" and d["finding_id"] == "id1"


def test_offline_run_agent_is_inert():
    # client=None (offline) must return '' without touching Bedrock or the cache
    assert triage.run_agent(None, "m", "sys", "user", [], {}) == ""


# ---- oracle receives the verifier's claimed path ----------------------------
def _oracle_finding(verdict):
    return {"id": "a", "tool": "cppcheck", "corroborating_tools": ["cppcheck"], "rule_id": "x",
            "cwe": ["CWE-120"], "category": "memory_safety", "severity": "high",
            "location": {"file": "nope.c", "start_line": 12}, "message": "m", "claude_verdict": verdict}


def test_oracle_prompt_includes_verifier_claim(monkeypatch):
    seen = {}

    def fake(client, model, system, user, *a, **k):
        seen["user"] = user
        return '```json\n{"id":"a","validated":false,"method":"static_only","diagnostics":[],"gaps":[]}\n```'

    monkeypatch.setattr(triage, "run_agent", fake)
    f = _oracle_finding({"reasoning": "argv reaches strcpy unbounded",
                         "reachability": {"source": "argv[1]", "sink": "strcpy(buf, argv1)"}})
    triage.validate_oracle(object(), "model", f, {"build": {}})
    assert "strcpy(buf, argv1)" in seen["user"]      # the claimed sink is handed to the oracle
    assert "argv[1]" in seen["user"]                 # ...and the claimed source
    assert "TRUE POSITIVE" in seen["user"]           # framed as a claim to check


def test_oracle_prompt_omits_claim_without_verdict(monkeypatch):
    seen = {}
    monkeypatch.setattr(triage, "run_agent",
                        lambda c, m, s, user, *a, **k: (seen.__setitem__("user", user) or
                                                        '```json\n{"id":"a","validated":false,"method":"static_only"}\n```'))
    triage.validate_oracle(object(), "model", _oracle_finding(None), {"build": {}})
    assert "TRUE POSITIVE" not in seen["user"]


def test_verifier_claim_helper():
    assert triage.verifier_claim({"claude_verdict": None}) == ""
    out = triage.verifier_claim({"claude_verdict": {"reasoning": "r", "reachability": {"sink": "S"}}})
    assert "S" in out and "TRUE POSITIVE" in out
