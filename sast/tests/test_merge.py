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
    # exact key value (with a CWE primary)
    assert m.cluster_key("a.c", 10, ["CWE-120"], "x") == "a.c|10|CWE-120"
    # no CWE falls back to category as primary
    assert m.cluster_key("a.c", 10, [], "secret") == "a.c|10|secret"


def test_cluster_key_lineless_findings_stay_distinct_per_finding():
    # two distinct CVEs in the same dependency file, both line-less, must NOT collapse
    a = m.cluster_key("requirements.txt", None, [], "dependency",
                      rule_id="CVE-2024-1", message="vuln in lib-a 1.0")
    b = m.cluster_key("requirements.txt", None, [], "dependency",
                      rule_id="CVE-2024-2", message="vuln in lib-b 2.0")
    assert a != b
    # but the same line-less finding from another tool still clusters (idempotent)
    a2 = m.cluster_key("requirements.txt", None, [], "dependency",
                       rule_id="CVE-2024-1", message="vuln in lib-a 1.0")
    assert a == a2
    # line-less keys differ from category by their discriminator and None line marker
    assert a.startswith("requirements.txt|None|dependency|")


def test_extract_cwe_scopes_to_relevant_fields():
    # properties.cwe stays primary (first)
    res = {"properties": {"cwe": ["CWE-120"], "tags": ["CWE-787"]},
           "message": {"text": "see CWE-89"}}
    out = m.extract_cwe(res)
    assert out[0] == "CWE-120"
    assert "CWE-787" in out and "CWE-89" in out
    # an incidental CWE buried elsewhere in the result is NOT captured
    res2 = {"properties": {"cwe": ["CWE-120"]}, "ruleId": "CWE-999-something",
            "helpUri": "http://x/CWE-401"}
    assert m.extract_cwe(res2) == ["CWE-120"]
