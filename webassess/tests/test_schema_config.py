import json
import pathlib

import jsonschema
import pytest
import yaml

WA = pathlib.Path(__file__).resolve().parents[1]
SCHEMA = json.loads((WA / "schema" / "webassess-summary.schema.json").read_text())


def minimal():
    return {"schema_version": SCHEMA["properties"]["schema_version"]["const"],
            "scan": {"targets": ["https://staging.app.internal"], "authorization_ref": "T-1",
                     "started_at": "2026-06-24T00:00:00Z"},
            "totals": {"by_severity": {}, "by_status": {}}, "findings": []}


def test_schema_valid():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)


def test_minimal_validates():
    jsonschema.validate(minimal(), SCHEMA)


def test_finding_validates():
    s = minimal()
    s["findings"] = [{"id": "f1", "source": "zap", "rule_id": "10202", "title": "BOLA",
                      "owasp": "A01:2021", "cwe": ["CWE-639"], "category": "access_control",
                      "severity": "high", "status": "confirmed", "baseline_status": "introduced",
                      "location": {"url": "https://staging.app.internal/api/orders/1", "method": "GET", "param": "id"},
                      "evidence": {"request": "GET /api/orders/1", "response_excerpt": "{...}", "note": None},
                      "verdict": {"is_true_positive": True, "confidence": "high", "reasoning": "x", "impact": "y"},
                      "oracle": {"validated": True, "method": "reproduced", "signal": "cross-tenant read"}}]
    jsonschema.validate(s, SCHEMA)


def test_bad_category_rejected():
    s = minimal()
    s["findings"] = [{"id": "f1", "source": "zap", "severity": "high", "status": "confirmed",
                      "category": "not_a_category", "location": {"url": "https://x"}}]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(s, SCHEMA)


def test_config_has_blocks():
    c = yaml.safe_load((WA / "config.yml").read_text())
    for k in ["scanners", "hunters", "oracle", "models", "baseline", "fail_on", "verification"]:
        assert k in c, f"config missing {k}"


def test_prompts_exist():
    for p in ("web_verifier", "exploit_oracle"):
        assert (WA / "prompts" / f"{p}.md").exists(), p
