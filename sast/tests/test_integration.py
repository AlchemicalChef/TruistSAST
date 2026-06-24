"""Subprocess integration tests — run the real scripts against a temp SAST_REPO_ROOT.
Hermetic: no Bedrock (triage runs with SAST_OFFLINE=1), no external scanners (synthetic SARIF)."""
import json
import os
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
SAST = REPO / "sast"
SCHEMA_VERSION = json.loads((SAST / "schema" / "sast-summary.schema.json").read_text())["properties"]["schema_version"]["const"]


def _run(script, tmp, env=None):
    e = dict(os.environ)
    e["SAST_REPO_ROOT"] = str(tmp)
    e.update(env or {})
    return subprocess.run([sys.executable, str(SAST / script)], env=e, capture_output=True, text=True)


def _write_summary(tmp, findings, version=SCHEMA_VERSION):
    (tmp / "reports").mkdir(parents=True, exist_ok=True)
    s = {"schema_version": version,
         "scan": {"scope": "diff", "commit": "abc", "started_at": "2026-06-24T00:00:00Z", "tools": []},
         "totals": {"by_severity": {}, "by_status": {}}, "findings": findings}
    (tmp / "reports" / "sast-summary.json").write_text(json.dumps(s))


def _confirmed_high(baseline_status="introduced"):
    return {"id": "x1", "tool": "semgrep", "rule_id": "sqli", "cwe": ["CWE-89"], "category": "injection",
            "severity": "high", "status": "confirmed", "baseline_status": baseline_status,
            "location": {"file": "a.py", "start_line": 1},
            "claude_verdict": {"is_true_positive": True, "confidence": "high", "reasoning": "r"},
            "oracle": None}


# ---- gate policy ------------------------------------------------------------
def test_gate_blocks_on_confirmed_high(tmp_path):
    _write_summary(tmp_path, [_confirmed_high()])
    assert _run("gate.py", tmp_path).returncode == 1


def test_gate_block_on_introduced_ignores_preexisting(tmp_path):
    _write_summary(tmp_path, [_confirmed_high(baseline_status="preexisting")])
    assert _run("gate.py", tmp_path, {"SAST_BLOCK_ON": "introduced"}).returncode == 0


def test_gate_block_on_introduced_blocks_introduced(tmp_path):
    _write_summary(tmp_path, [_confirmed_high(baseline_status="introduced")])
    assert _run("gate.py", tmp_path, {"SAST_BLOCK_ON": "introduced"}).returncode == 1


def test_gate_passes_when_only_deferred(tmp_path):
    f = _confirmed_high(); f["status"] = "deferred"; f["claude_verdict"] = None
    _write_summary(tmp_path, [f])
    assert _run("gate.py", tmp_path).returncode == 0


# ---- offline end-to-end: synthetic SARIF -> merge -> triage -> gate ---------
def test_e2e_offline(tmp_path):
    raw = tmp_path / "reports" / "raw"
    raw.mkdir(parents=True)
    sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "semgrep"}}, "results": [
        {"ruleId": "sqli", "level": "error", "message": {"text": "SQL injection CWE-89"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"},
                        "region": {"startLine": 5, "snippet": {"text": "execute(q)"}}}}],
         "properties": {"cwe": ["CWE-89"], "security-severity": "8.0"}}]}]}
    (raw / "semgrep.sarif").write_text(json.dumps(sarif))

    assert _run("merge_sarif.py", tmp_path).returncode == 0
    norm = json.loads((tmp_path / "reports" / "normalized-findings.json").read_text())
    assert len(norm) == 1 and norm[0]["fingerprint"] and norm[0]["severity"] == "high"

    r = _run("triage.py", tmp_path, {"SAST_OFFLINE": "1"})
    assert r.returncode == 0, r.stderr
    s = json.loads((tmp_path / "reports" / "sast-summary.json").read_text())
    schema = json.loads((SAST / "schema" / "sast-summary.schema.json").read_text())
    assert s["schema_version"] == schema["properties"]["schema_version"]["const"]  # no drift
    assert s["totals"]["raw_findings"] == 1
    assert s["diagnostics"] == []                 # clean offline run, no operational issues
    assert isinstance(s["improvements"], list)    # self-improvement channel present
    assert s["findings"][0]["status"] == "deferred"   # offline = no LLM verdict
    assert (tmp_path / "reports" / "diagnostics.json").exists()
    assert (tmp_path / "reports" / "improvements.json").exists()

    assert _run("gate.py", tmp_path).returncode == 0  # deferred doesn't block
