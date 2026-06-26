from datetime import date, datetime

import baseline

TODAY = date(2026, 6, 24)


def mkf(file="a.c", line=10, snippet="strcpy(b,a)", cwe=("CWE-120",), rule="FF1001",
        cat="memory_safety", sev="high", status="confirmed", tp=True):
    f = {"rule_id": rule, "category": cat, "cwe": list(cwe), "severity": sev, "status": status,
         "location": {"file": file, "start_line": line, "snippet": snippet},
         "claude_verdict": {"is_true_positive": tp, "confidence": "high", "reasoning": "r", "remediation": "fix"}}
    f["fingerprint"] = baseline.fingerprint(f)
    return f


def test_fingerprint_is_line_insensitive():
    assert baseline.fingerprint(mkf(line=10)) == baseline.fingerprint(mkf(line=999))


def test_fingerprint_changes_on_code_edit():
    assert baseline.fingerprint(mkf(snippet="strcpy(b,a)")) != baseline.fingerprint(mkf(snippet="strncpy(b,a,63)"))


def test_preexisting_carries_verdict_forward(tmp_path):
    bp = tmp_path / "baseline.json"
    baseline.update_baseline([mkf()], bp, today=TODAY)
    db = baseline.load_baseline(bp)
    g = mkf(line=50, status="needs_review")          # same code, moved line, fresh (no verdict)
    g["claude_verdict"] = None
    to_triage = baseline.apply_baseline([g], db, [], today=TODAY)
    assert g["baseline_status"] == "preexisting"
    assert g["status"] == "confirmed"                # carried from baseline
    assert g["claude_verdict"]["is_true_positive"] is True
    assert to_triage == []                           # not re-triaged


def test_new_finding_is_introduced_and_triaged():
    g = mkf(file="brand_new.c")
    to_triage = baseline.apply_baseline([g], {}, [])
    assert g["baseline_status"] == "introduced"
    assert to_triage == [g]


def test_waiver_by_rule_and_path():
    g = mkf(file="tests/x.c", rule="B105")
    w = [{"rule_id": "B105", "path": "tests/*", "reason": "fixtures", "approver": "a", "expires": "2030-01-01"}]
    baseline.apply_baseline([g], {}, w, today=TODAY)
    assert g["baseline_status"] == "waived"
    assert g["status"] == "suppressed"


def test_waiver_with_datetime_expiry_still_suppresses():
    # YAML parses `2030-01-01 10:00:00` into a datetime; an unexpired waiver must
    # still suppress (previously date.fromisoformat(str(dt)) raised → dropped).
    g = mkf(file="x.c")
    w = [{"fingerprint": g["fingerprint"], "reason": "x", "approver": "a",
          "expires": datetime(2030, 1, 1, 10, 0, 0)}]
    baseline.apply_baseline([g], {}, w, today=TODAY)
    assert g["baseline_status"] == "waived"
    assert g["status"] == "suppressed"


def test_waiver_with_datetime_expiry_expires():
    g = mkf(file="x.c")
    db = {g["fingerprint"]: {"status": "suppressed", "is_true_positive": False, "reasoning": "x"}}
    w = [{"fingerprint": g["fingerprint"], "reason": "x", "approver": "a",
          "expires": datetime(2020, 1, 1, 10, 0, 0)}]
    baseline.apply_baseline([g], db, w, today=TODAY)
    assert g["baseline_status"] == "preexisting"   # expired datetime waiver ignored


def test_unparseable_waiver_expiry_keeps_suppressing(capsys):
    # fail-safe: a garbage expiry must keep suppressing, not silently drop it.
    g = mkf(file="x.c")
    w = [{"fingerprint": g["fingerprint"], "reason": "x", "approver": "a", "expires": "not-a-date"}]
    baseline.apply_baseline([g], {}, w, today=TODAY)
    assert g["baseline_status"] == "waived"
    assert "WARNING" in capsys.readouterr().err


def test_snippetless_findings_on_different_lines_do_not_collide():
    # no snippet → same file+CWE+rule but different lines must NOT share a fingerprint.
    a = mkf(file="dep.txt", line=10, snippet=None)
    b = mkf(file="dep.txt", line=200, snippet=None)
    assert baseline.fingerprint(a) != baseline.fingerprint(b)
    # carried-forward verdict must not bleed across the two distinct findings
    bp_db = {a["fingerprint"]: {"status": "confirmed", "is_true_positive": True,
                                "reasoning": "r", "confidence": "high"}}
    nb = mkf(file="dep.txt", line=200, snippet=None, status="needs_review")
    nb["claude_verdict"] = None
    to_triage = baseline.apply_baseline([nb], bp_db, [], today=TODAY)
    assert nb["baseline_status"] == "introduced"   # did not inherit a's verdict
    assert to_triage == [nb]


def test_preexisting_none_confidence_coalesces_to_medium():
    g = mkf(file="x.c", status="needs_review")
    g["claude_verdict"] = None
    db = {g["fingerprint"]: {"status": "confirmed", "is_true_positive": True,
                             "reasoning": "r", "confidence": None}}
    baseline.apply_baseline([g], db, [], today=TODAY)
    assert g["claude_verdict"]["confidence"] == "medium"


def test_expired_waiver_falls_through_to_baseline():
    g = mkf(file="x.c")
    db = {g["fingerprint"]: {"status": "suppressed", "is_true_positive": False, "reasoning": "x"}}
    w = [{"fingerprint": g["fingerprint"], "reason": "x", "approver": "a", "expires": "2020-01-01"}]
    baseline.apply_baseline([g], db, w, today=TODAY)
    assert g["baseline_status"] == "preexisting"     # expired waiver ignored


def test_update_preserves_first_seen(tmp_path):
    f = mkf()
    bp = tmp_path / "b.json"
    baseline.update_baseline([f], bp, today=date(2026, 1, 1))
    baseline.update_baseline([f], bp, today=TODAY)
    entry = baseline.load_baseline(bp)[f["fingerprint"]]
    assert entry["first_seen"] == "2026-01-01"
    assert entry["last_seen"] == "2026-06-24"


def test_deferred_and_waived_not_persisted(tmp_path):
    bp = tmp_path / "b.json"
    deferred = mkf(file="d.c", status="deferred")
    waived = mkf(file="w.c", status="suppressed")
    waived["baseline_status"] = "waived"
    baseline.update_baseline([deferred, waived, mkf(file="keep.c")], bp, today=TODAY)
    assert len(baseline.load_baseline(bp)) == 1       # only the real finding
