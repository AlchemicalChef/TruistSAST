import merge_sarif as m


def test_severity_from_level():
    assert m.severity_from_result({"level": "error"}) == "high"
    assert m.severity_from_result({"level": "warning"}) == "medium"
    assert m.severity_from_result({"level": "note"}) == "low"


def test_security_severity_overrides_level():
    assert m.severity_from_result({"level": "warning", "properties": {"security-severity": "9.1"}}) == "critical"
    assert m.severity_from_result({"level": "warning", "properties": {"security-severity": "7.5"}}) == "high"
    assert m.severity_from_result({"level": "error", "properties": {"security-severity": "2.0"}}) == "low"


def test_categorize():
    assert m.categorize("gitleaks", "aws-access-key", ["CWE-798"]) == "secret"
    assert m.categorize("cppcheck", "bufferAccessOutOfBounds", ["CWE-120"]) == "memory_safety"
    assert m.categorize("semgrep", "sqli", ["CWE-89"]) == "injection"
    assert m.categorize("trivy", "CVE-2024-1", []) == "dependency"


def test_extract_cwe_dedupes_across_props_and_text():
    res = {"properties": {"cwe": ["CWE-120"]}, "message": {"text": "CWE-120 and CWE-787"}}
    out = m.extract_cwe(res)
    assert "CWE-120" in out and "CWE-787" in out
    assert len(out) == len(set(out))


def test_cluster_key_collapses_category_keeps_line_and_cwe():
    # same file+line+primary-CWE clusters across tools regardless of category
    assert m.cluster_key("a.c", 10, ["CWE-120"], "memory_safety") == m.cluster_key("a.c", 10, ["CWE-120"], "other")
    # different line is a different cluster
    assert m.cluster_key("a.c", 10, ["CWE-120"], "x") != m.cluster_key("a.c", 11, ["CWE-120"], "x")
    # no CWE falls back to category
    assert m.cluster_key("a.c", 10, [], "secret") == m.cluster_key("a.c", 10, [], "secret")
