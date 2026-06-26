"""Patch pipeline: deterministic helpers + a mocked-LLM RCA->generate->validate->judge->reflect flow.
No real Bedrock. Proves the anti-symptom-suppression guards (LLM-judge + only-source-modified)."""
import json

import engine
import patch

SRC_DIFF = ("--- a/src/cli.c\n+++ b/src/cli.c\n@@ -39,7 +39,7 @@\n"
            "-    strcpy(buf, input);\n+    snprintf(buf, sizeof buf, \"%s\", input);\n")
TEST_DIFF = "--- a/tests/test_cli.c\n+++ b/tests/test_cli.c\n@@ -1,1 +1,1 @@\n-old\n+new\n"
# Real source whose basename happens to contain 'fuzz' — must NOT be classed non-source.
FUZZ_SRC_DIFF = "--- a/src/fuzz.c\n+++ b/src/fuzz.c\n@@ -1,1 +1,1 @@\n-old\n+new\n"
GRADLE_DIFF = ("--- a/build.gradle.kts\n+++ b/build.gradle.kts\n@@ -1,1 +1,1 @@\n-old\n+new\n")
NO_HEADER_DIFF = "@@ -1,1 +1,1 @@\n-old\n+new\n"   # unparseable: no +++ headers


def _ctx(tmp):
    return {"load_prompt": lambda n: n, "read_tools": [], "read_impls": {}, "reports": tmp}


def _finding():
    return {"id": "f1", "tool": "cppcheck", "rule_id": "r", "title": "strcpy overflow",
            "cwe": ["CWE-120"], "category": "memory_safety", "severity": "high", "status": "confirmed",
            "location": {"file": "src/cli.c", "start_line": 40, "snippet": "strcpy(buf,input)"},
            "claude_verdict": {"is_true_positive": True, "confidence": "high", "reasoning": "x"},
            "oracle": None, "message": "m"}


# ---- deterministic helpers --------------------------------------------------
def test_diff_files_and_source_only():
    assert patch._diff_files(SRC_DIFF) == ["src/cli.c"]
    assert patch._only_source_modified(SRC_DIFF) is True
    assert patch._only_source_modified(TEST_DIFF) is False      # editing tests = gaming validation
    assert patch._only_source_modified("") is None


def test_real_source_named_fuzz_is_source():
    assert patch._diff_files(FUZZ_SRC_DIFF) == ["src/fuzz.c"]
    assert patch._only_source_modified(FUZZ_SRC_DIFF) is True    # fuzz.c is genuine source, not a fuzz/ dir


def test_build_file_is_non_source():
    assert patch._only_source_modified(GRADLE_DIFF) is False     # build.gradle.kts is non-source


def test_diff_files_strips_trailing_tab_timestamp():
    d = ("--- a/src/cli.c\t2026-01-01 12:00:00.000000000 +0000\n"
         "+++ b/src/cli.c\t2026-01-02 12:00:00.000000000 +0000\n@@ -1,1 +1,1 @@\n-old\n+new\n")
    assert patch._diff_files(d) == ["src/cli.c"]
    svn = "--- a/src/cli.c\t(revision 9)\n+++ b/src/cli.c\t(working copy)\n@@ -1,1 +1,1 @@\n-old\n+new\n"
    assert patch._diff_files(svn) == ["src/cli.c"]


def test_disabled_or_offline_is_noop():
    f = _finding()
    assert patch.run(None, "m", [f], {"patching": {"enabled": True}}, _ctx(None)) == (0, 0)   # no client
    assert patch.run(object(), "m", [f], {"patching": {"enabled": False}}, _ctx(None)) == (0, 0)
    assert "patch" not in f


# ---- mocked-LLM flows -------------------------------------------------------
def _rca():
    return ('```json\n{"id":"f1","root_cause":"unbounded strcpy into buf[64]",'
            '"fault_location":{"file":"src/cli.c","line":42,"function":"copy_arg"},'
            '"strategy":"snprintf bounded by sizeof","invariants_to_preserve":"short inputs unchanged",'
            '"confidence":"high"}\n```')


def test_accepted_patch_is_proposed_and_written(tmp_path, monkeypatch):
    def fake(client, model, system, user, tools, impls, **kw):
        if system == "root_cause_analyzer":
            return _rca()
        if system == "patch_generator":
            return '```json\n' + json.dumps({"id": "f1", "strategy": "snprintf",
                    "files_modified": ["src/cli.c"], "diff": SRC_DIFF}) + '\n```'
        if system == "patch_validator":
            return ('```json\n{"id":"f1","verdict":"accept","addresses_root_cause":true,'
                    '"preserves_behavior":true,"superficial":false,"reasoning":"bounds the copy"}\n```')
        return ""
    monkeypatch.setattr(engine, "run_agent", fake)
    f = _finding()
    cfg = {"patching": {"enabled": True, "min_severity": "high", "max_attempts": 2}}
    proposed, validated = patch.run(object(), "m", [f], cfg, _ctx(tmp_path))
    assert (proposed, validated) == (1, 0)                       # accepted but not deterministically re-validated
    p = f["patch"]
    assert p["status"] == "proposed"
    assert p["root_cause"] and p["fault_location"]["function"] == "copy_arg"
    assert p["validation"]["only_source_modified"] is True
    assert p["judge"]["verdict"] == "accept" and p["judge"]["superficial"] is False
    assert (tmp_path / "patches" / "f1.diff").read_text() == SRC_DIFF


def test_superficial_patch_is_rejected_after_retries(tmp_path, monkeypatch):
    calls = {"gen": 0}
    def fake(client, model, system, user, tools, impls, **kw):
        if system == "root_cause_analyzer":
            return _rca()
        if system == "patch_generator":
            calls["gen"] += 1
            return '```json\n' + json.dumps({"id": "f1", "diff": SRC_DIFF, "strategy": "try/catch"}) + '\n```'
        if system == "patch_validator":
            return ('```json\n{"id":"f1","verdict":"reject","addresses_root_cause":false,'
                    '"preserves_behavior":true,"superficial":true,"reasoning":"wraps the crash in a guard"}\n```')
        return ""
    monkeypatch.setattr(engine, "run_agent", fake)
    f = _finding()
    cfg = {"patching": {"enabled": True, "min_severity": "high", "max_attempts": 2}}
    proposed, validated = patch.run(object(), "m", [f], cfg, _ctx(tmp_path))
    assert (proposed, validated) == (0, 0)
    assert f["patch"]["status"] == "rejected"
    assert calls["gen"] == 2                                     # reflection retry happened
    assert not (tmp_path / "patches" / "f1.diff").exists()       # nothing written for a rejected patch


def test_non_source_diff_is_rejected(tmp_path, monkeypatch):
    def fake(client, model, system, user, tools, impls, **kw):
        if system == "root_cause_analyzer":
            return _rca()
        if system == "patch_generator":
            return '```json\n' + json.dumps({"id": "f1", "diff": TEST_DIFF}) + '\n```'
        if system == "patch_validator":     # even if the judge is fooled, the deterministic check blocks it
            return '```json\n{"id":"f1","verdict":"accept","superficial":false,"reasoning":"looks fine"}\n```'
        return ""
    monkeypatch.setattr(engine, "run_agent", fake)
    f = _finding()
    cfg = {"patching": {"enabled": True, "min_severity": "high", "max_attempts": 1}}
    patch.run(object(), "m", [f], cfg, _ctx(tmp_path))
    assert f["patch"]["status"] == "rejected"
    assert f["patch"]["validation"]["only_source_modified"] is False


def test_unverifiable_diff_is_rejected_fail_closed(tmp_path, monkeypatch):
    """A diff with no parseable +++ headers (only_source_modified None) must fail CLOSED:
    reject even when the judge accepts, and record an 'unverifiable_diff' diagnostic."""
    def fake(client, model, system, user, tools, impls, **kw):
        if system == "root_cause_analyzer":
            return _rca()
        if system == "patch_generator":
            return '```json\n' + json.dumps({"id": "f1", "diff": NO_HEADER_DIFF}) + '\n```'
        if system == "patch_validator":      # judge is fooled; the fail-closed check must still block it
            return '```json\n{"id":"f1","verdict":"accept","superficial":false,"reasoning":"looks fine"}\n```'
        return ""
    monkeypatch.setattr(engine, "run_agent", fake)
    f = _finding()
    cfg = {"patching": {"enabled": True, "min_severity": "high", "max_attempts": 1}}
    proposed, validated = patch.run(object(), "m", [f], cfg, _ctx(tmp_path))
    assert (proposed, validated) == (0, 0)
    assert f["patch"]["status"] == "rejected"
    assert f["patch"]["validation"]["only_source_modified"] is None
    assert any(d["type"] == "unverifiable_diff" for d in f["patch"]["diagnostics"])
    assert not (tmp_path / "patches" / "f1.diff").exists()
