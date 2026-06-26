"""Orchestrator wiring: offline (no network/LLM) + a mocked-LLM online flow (verify → panel →
read-only oracle → schema-valid report). No real Bedrock, no real HTTP."""
import json
import sys

import assess
import engine


def _candidate():
    return {"id": "f1", "fingerprint": "f1", "source": "zap", "corroborating_sources": ["zap"],
            "rule_id": "10202", "title": "Possible BOLA", "owasp": "A01:2021", "cwe": ["CWE-639"],
            "category": "access_control", "severity": "high", "status": "needs_review",
            "baseline_status": None, "prescore": None, "confidence_score": None,
            "location": {"url": "https://staging.app.internal/api/orders/1", "method": "GET", "param": "id"},
            "evidence": {"note": "id param looks like a direct object reference"}, "verdict": None, "oracle": None}


def _write_inputs(tmp_path):
    (tmp_path / "webassess-candidates.json").write_text(json.dumps([_candidate()]))
    scope = tmp_path / "scope.yml"
    scope.write_text("authorized: true\nauthorization_ref: T-1\ntargets: [\"https://staging.app.internal\"]\n"
                     "safe_mode: true\nrate_limit_per_sec: 0\n")
    return scope


def test_offline_wiring(tmp_path, monkeypatch):
    monkeypatch.setattr(assess, "OFFLINE", True)
    monkeypatch.setattr(assess, "REPORTS", tmp_path)
    scope = _write_inputs(tmp_path)
    monkeypatch.setattr(sys, "argv", ["assess.py", "--scope", str(scope), "--config", str(assess.HERE / "config.yml")])
    assert assess.main() == 0
    s = json.loads((tmp_path / "webassess-summary.json").read_text())
    assert s["findings"][0]["status"] == "deferred"      # offline = no verdict
    assert s["scan"]["requests_sent"] == 0               # nothing sent
    assert s["totals"]["exploit_confirmed"] == 0


def test_online_flow_mocked_llm(tmp_path, monkeypatch):
    def fake(client, model, system, user, tools, impls, **kw):
        if "web application security reviewer" in system:        # verifier + panel
            return ('```json\n{"is_true_positive": true, "confidence": "high", "severity": "high", '
                    '"category": "access_control", "owasp": "A01:2021", "reasoning": "BOLA confirmed", '
                    '"remediation": "object-level authz", "impact": "read other users\' orders"}\n```')
        if "dynamic confirmation oracle" in system:              # read-only exploit oracle
            return ('```json\n{"validated": true, "method": "reproduced", '
                    '"signal": "cross-tenant order read", "diagnostics": [], "gaps": []}\n```')
        return ""
    monkeypatch.setattr(assess, "OFFLINE", False)
    monkeypatch.setattr(assess, "REPORTS", tmp_path)
    monkeypatch.setattr(engine, "run_agent", fake)
    monkeypatch.setattr(engine, "make_client", lambda: object())
    scope = _write_inputs(tmp_path)
    monkeypatch.setattr(sys, "argv", ["assess.py", "--scope", str(scope), "--config", str(assess.HERE / "config.yml")])

    assert assess.main() == 1                            # confirmed high → gate blocks
    s = json.loads((tmp_path / "webassess-summary.json").read_text())
    f = s["findings"][0]
    assert f["status"] == "confirmed"                    # verifier verdict flowed → status
    assert f["verdict"]["votes"] and len(f["verdict"]["votes"]) == 2   # panel ran
    assert "severity" not in f["verdict"]                # verdict trimmed to schema keys
    assert f["oracle"]["validated"] is True              # dynamic oracle confirmed
    assert s["totals"]["exploit_confirmed"] == 1
    assert s["gate"]["passed"] is False and "f1" in s["gate"]["blocking_finding_ids"]


def test_http_request_tool_refusal_and_offline(tmp_path, monkeypatch):
    """[#15] the only network tool is fully scope-enforced: out-of-scope → refused; offline → no request."""
    scope_file = tmp_path / "scope.yml"
    scope_file.write_text("authorized: true\nauthorization_ref: T-1\n"
                          "targets: [\"https://staging.app.internal\"]\nsafe_mode: true\nrate_limit_per_sec: 0\n")
    scope = assess.Scope.load(str(scope_file))

    monkeypatch.setattr(assess, "OFFLINE", False)        # online → real GuardedHTTPClient is built
    _tools, impls, _g = assess.http_tools(scope)
    refused = impls["http_request"](method="GET", url="https://evil.com/")
    assert refused.startswith("refused by scope policy")

    monkeypatch.setattr(assess, "OFFLINE", True)         # offline → no client, no request sent
    _tools2, impls2, _g2 = assess.http_tools(scope)
    assert impls2["http_request"](method="GET", url="https://staging.app.internal/") == "offline: no request sent"


def test_online_degradation_no_crash(tmp_path, monkeypatch):
    """[nit] an empty/failed LLM response degrades to 'deferred' with a diagnostic; main() still returns an int."""
    def fake(client, model, system, user, tools, impls, **kw):
        return "not json at all"                         # unparseable → _llm records a diagnostic, verdict=None
    monkeypatch.setattr(assess, "OFFLINE", False)
    monkeypatch.setattr(assess, "REPORTS", tmp_path)
    monkeypatch.setattr(engine, "run_agent", fake)
    monkeypatch.setattr(engine, "make_client", lambda: object())
    scope = _write_inputs(tmp_path)
    monkeypatch.setattr(sys, "argv", ["assess.py", "--scope", str(scope), "--config", str(assess.HERE / "config.yml")])

    rc = assess.main()
    assert isinstance(rc, int)                           # no crash, real exit code
    s = json.loads((tmp_path / "webassess-summary.json").read_text())
    assert s["findings"][0]["status"] == "deferred"      # no verdict → deferred
    assert s["diagnostics"]                               # unparseable_response diagnostic present


def test_injected_candidate_bad_severity_is_clamped(tmp_path, monkeypatch):
    """[#53] an injected candidate with an unknown severity must be clamped, not crash synthesize."""
    cand = _candidate()
    cand["severity"] = "BOGUS"
    (tmp_path / "webassess-candidates.json").write_text(json.dumps([cand]))
    scope = tmp_path / "scope.yml"
    scope.write_text("authorized: true\nauthorization_ref: T-1\ntargets: [\"https://staging.app.internal\"]\n"
                     "safe_mode: true\nrate_limit_per_sec: 0\n")
    monkeypatch.setattr(assess, "OFFLINE", True)
    monkeypatch.setattr(assess, "REPORTS", tmp_path)
    monkeypatch.setattr(sys, "argv", ["assess.py", "--scope", str(scope), "--config", str(assess.HERE / "config.yml")])
    assert assess.main() == 0
    s = json.loads((tmp_path / "webassess-summary.json").read_text())
    assert s["findings"][0]["severity"] == "medium"      # clamped default
