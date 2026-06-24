import json
import pathlib

import jsonschema
import pytest
import yaml

SAST = pathlib.Path(__file__).resolve().parents[1]
SCHEMA = json.loads((SAST / "schema" / "sast-summary.schema.json").read_text())

ROLES = ["prescreener", "semantic_analyzer", "vuln_triager", "memory_safety_auditor",
         "secret_validator", "second_opinion", "pov_validator", "variant_rule_writer",
         "symbolic_validator", "improvement_reviewer"]


def minimal_summary():
    return {"schema_version": SCHEMA["properties"]["schema_version"]["const"],
            "scan": {"scope": "full", "commit": "abc", "started_at": "2026-06-24T00:00:00Z", "tools": []},
            "totals": {"by_severity": {}, "by_status": {}},
            "findings": []}


def test_schema_itself_is_valid():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)


def test_minimal_summary_validates():
    jsonschema.validate(minimal_summary(), SCHEMA)


def test_wrong_version_rejected():
    s = minimal_summary(); s["schema_version"] = "9.9.9"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(s, SCHEMA)


def test_missing_required_block_rejected():
    s = minimal_summary(); del s["totals"]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(s, SCHEMA)


def test_diagnostics_and_oracle_diagnostics_validate():
    s = minimal_summary()
    s["diagnostics"] = [{"stage": "oracle", "type": "build_failed", "detail": "x", "finding_id": "f1"}]
    s["findings"] = [{"id": "f1", "tool": "semgrep", "rule_id": "r", "severity": "high", "status": "confirmed",
                      "location": {"file": "a.py"},
                      "oracle": {"validated": False, "method": "static_only",
                                 "diagnostics": [{"type": "build_failed", "detail": "boom"}]}}]
    jsonschema.validate(s, SCHEMA)


def test_improvements_and_oracle_gaps_validate():
    s = minimal_summary()
    s["improvements"] = [{"target": "vuln_triager", "gap": "over-confirmed", "suggestion": "tighten bar",
                          "evidence": ["f1"], "priority": "high", "source": "engine"}]
    s["findings"] = [{"id": "f1", "tool": "semgrep", "rule_id": "r", "severity": "high", "status": "confirmed",
                      "location": {"file": "a.py"},
                      "oracle": {"validated": False, "method": "static_only",
                                 "gaps": [{"target": "memory_safety_auditor", "gap": "g", "suggestion": "s"}]}}]
    jsonschema.validate(s, SCHEMA)


def test_bad_improvement_target_rejected():
    s = minimal_summary()
    s["improvements"] = [{"target": "not_a_real_agent", "gap": "x", "suggestion": "y", "source": "engine"}]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(s, SCHEMA)


def test_all_role_prompts_exist():
    for r in ROLES:
        assert (SAST / "prompts" / f"{r}.md").exists(), f"missing prompt: {r}"


def test_config_has_required_blocks():
    c = yaml.safe_load((SAST / "config.yml").read_text())
    for key in ["scanners", "fail_on", "block_on", "prefilter", "semantic_analysis", "verification",
                "oracle", "build", "models", "baseline", "variant_analysis", "bedrock", "symbolic",
                "gap_analysis", "improvement_review"]:
        assert key in c, f"config missing: {key}"
    for mk in ["primary", "prescreen", "second_opinion"]:
        assert mk in c["models"], f"models missing: {mk}"
