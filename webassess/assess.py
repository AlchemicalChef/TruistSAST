#!/usr/bin/env python3
"""Web assessment orchestrator (Phase 1): scope-gated, hybrid scanners + LLM verification + dynamic
read-only exploit confirmation. Reuses the SAST Bedrock engine (triage.run_agent) — every HTTP call
the LLM makes is routed through the GuardedHTTPClient, so the agent cannot leave scope.

Flow:  authorize → gather candidates (scanners / injected file) → LLM verify (with http_request tool)
       → model-diverse panel (high sev) → read-only exploit oracle → synthesize schema-valid report
       → diagnostics + improvement suggestions.

Env:  WEBASSESS_OFFLINE=1 skips the network + Bedrock (wiring smoke test). AWS creds for live runs.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))  # repo root → the shared Bedrock engine
import engine  # noqa: E402  (run_agent / extract_json / make_client / record_diag / configure / _DIAG)

from httpclient import GuardedHTTPClient  # noqa: E402
from scope import Scope, ScopeError  # noqa: E402

OFFLINE = os.environ.get("WEBASSESS_OFFLINE") == "1"
ORDER = ["info", "low", "medium", "high", "critical"]
SCHEMA = HERE / "schema" / "webassess-summary.schema.json"
REPORTS = Path(os.environ.get("WEBASSESS_REPORTS", HERE.parent / "reports"))
V_KEYS = {"is_true_positive", "confidence", "reasoning", "remediation", "impact", "votes"}
O_KEYS = {"validated", "method", "signal", "diagnostics", "gaps"}
CATS = {"access_control", "injection", "xss", "ssrf", "auth_session", "csrf", "misconfig",
        "sensitive_data", "open_redirect", "dependency", "other"}


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sev_idx(s):
    return ORDER.index(s) if s in ORDER else 1


def http_tools(scope):
    """The only tool the LLM gets that touches the network — fully scope-enforced."""
    guarded = None if OFFLINE else GuardedHTTPClient(scope)

    def tool_http(method="GET", url="", headers=None, body=None):
        if guarded is None:
            return "offline: no request sent"
        try:
            return json.dumps(guarded.request(method, url, headers=headers, body=body).redacted())
        except ScopeError as e:
            return f"refused by scope policy: {e}"   # the agent learns it cannot go there
    tools = [{"name": "http_request",
              "description": "Send an in-scope HTTP request and get the redacted status/headers/body. "
                             "Out-of-scope hosts and destructive verbs are refused. Read-only confirmation only.",
              "input_schema": {"type": "object", "properties": {
                  "method": {"type": "string"}, "url": {"type": "string"},
                  "headers": {"type": "object"}, "body": {"type": "string"}}, "required": ["method", "url"]}}]
    return tools, {"http_request": tool_http}, guarded


def _llm(client, model, role, user, tools, impls, label):
    txt = engine.run_agent(client, model, (HERE / "prompts" / f"{role}.md").read_text(),
                           user, tools, impls, max_tokens=8000, label=label)
    v = engine.extract_json(txt)
    if v is None and txt:
        engine.record_diag("verify", "unparseable_response", f"{role} returned no JSON", label)
    return v


def absorb(f, v):
    if not v:
        f["verdict"] = None
        return
    if v.get("severity") in ORDER:
        f["severity"] = v["severity"]
    if v.get("category") in CATS:
        f["category"] = v["category"]
    if v.get("owasp"):
        f["owasp"] = v["owasp"]
    vd = {k: v[k] for k in V_KEYS if k in v}
    # backfill schema-required keys (the LLM may omit/garble them)
    vd["is_true_positive"] = engine.as_bool(vd.get("is_true_positive"))
    vd["confidence"] = engine.clamp(vd.get("confidence"), {"low", "medium", "high"}, "medium")
    vd["reasoning"] = vd.get("reasoning") or ""
    f["verdict"] = vd


def finalize(f, v, panel_agree):
    if v is None:
        f["verdict"] = None
        return "deferred"
    absorb(f, v)
    scanner_high = sev_idx(f["severity"]) >= sev_idx("high") and f["source"] != "llm"
    if not v.get("is_true_positive", False):
        return "needs_review" if scanner_high else "suppressed"
    if panel_agree is False:
        return "needs_review"
    return "new" if f["source"] == "llm" else "confirmed"


def confidence(f):
    base = {"low": 0.4, "medium": 0.7, "high": 0.9}.get((f.get("verdict") or {}).get("confidence"),
                                                        f.get("prescore") or 0.3)
    if (f.get("oracle") or {}).get("validated"):
        base = 0.95
    return round(min(1.0, base), 2)


def load_candidates(scope, cfg):
    cand_file = REPORTS / "webassess-candidates.json"
    if cand_file.exists():
        cands = json.loads(cand_file.read_text())
        for c in cands:  # injected candidates aren't severity-normalized — clamp like scan._norm does
            c["severity"] = engine.clamp(c.get("severity"), set(ORDER), "medium")
        return cands, [{"name": "injected", "status": "ran"}]
    if OFFLINE:
        return [], []
    import scan
    return scan.scan(scope, cfg)


def synthesize(findings, scope, cfg, statuses, model):
    by_sev = {s: 0 for s in ORDER}
    by_status, by_base = {}, {}
    confirmed_exploit = 0
    for f in findings:
        f["confidence_score"] = confidence(f)
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1
        if f.get("baseline_status"):
            by_base[f["baseline_status"]] = by_base.get(f["baseline_status"], 0) + 1
        if (f.get("oracle") or {}).get("validated"):
            confirmed_exploit += 1
    summary = {
        "schema_version": json.loads(SCHEMA.read_text())["properties"]["schema_version"]["const"],
        "scan": {"targets": scope.targets, "authorization_ref": scope.authorization_ref,
                 "safe_mode": scope.safe_mode, "started_at": now(), "completed_at": now(),
                 "triage_model": model, "requests_sent": scope.request_count, "scanners": statuses},
        "totals": {"raw_findings": len(findings), "exploit_confirmed": confirmed_exploit,
                   "by_severity": by_sev, "by_status": by_status, "by_baseline": by_base},
        "diagnostics": list(engine._DIAG),
        "improvements": analyze_gaps(findings),
        "findings": findings,
    }
    fail_on = os.environ.get("SAST_FAIL_ON", cfg.get("fail_on", "high"))
    block_on = os.environ.get("SAST_BLOCK_ON", cfg.get("block_on", "all"))
    blocking = [f["id"] for f in findings
                if f["status"] in ("confirmed", "new") and sev_idx(f["severity"]) >= sev_idx(fail_on)
                and (block_on != "introduced" or f.get("baseline_status") in ("introduced", None))]
    summary["gate"] = {"fail_on": fail_on, "block_on": block_on,
                       "passed": not blocking, "blocking_finding_ids": blocking}
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "webassess-summary.json").write_text(json.dumps(summary, indent=2))
    try:
        import jsonschema
        jsonschema.validate(summary, json.loads(SCHEMA.read_text()))
        print("[assess] summary validated against schema")
    except ImportError:
        pass
    except Exception as exc:  # loud, labeled failure (mirror the SAST side) — never a bare traceback
        print(f"[assess] SCHEMA VALIDATION FAILED: {exc}")
        raise
    return summary, not blocking


def analyze_gaps(findings):
    """Same idea as SAST: oracle-couldn't-confirm-a-confirmed-finding + scanner coverage gaps."""
    imps = []
    over = [f["id"] for f in findings if f["status"] == "confirmed"
            and (f.get("oracle") or {}).get("method") == "static_only"
            and not (f.get("oracle") or {}).get("validated")
            and not (f.get("oracle") or {}).get("diagnostics")]
    if over:
        imps.append({"target": "web_verifier", "source": "engine", "priority": "high",
                     "gap": f"{len(over)} finding(s) confirmed by the verifier could not be demonstrated by the oracle.",
                     "suggestion": "Tighten web_verifier: require an observed response signal (reflected payload / "
                                   "cross-tenant data / status change) before is_true_positive=true.",
                     "evidence": over})
    llm_only = [f["id"] for f in findings if f["status"] in ("confirmed", "new") and f["source"] == "llm"]
    if llm_only:
        imps.append({"target": "scanners", "source": "engine", "priority": "medium",
                     "gap": f"{len(llm_only)} confirmed finding(s) came from the LLM, not ZAP/Nuclei.",
                     "suggestion": "Add a Nuclei template / ZAP rule for these patterns to catch them deterministically.",
                     "evidence": llm_only})
    for f in findings:  # lift oracle gaps
        for g in ((f.get("oracle") or {}).get("gaps") or []):
            imps.append({**g, "source": "oracle", "evidence": [f["id"]],
                         "priority": g.get("priority", "medium")})
    return imps


def main():
    ap = argparse.ArgumentParser(description="Scope-gated web application assessment.")
    ap.add_argument("--scope", default=str(HERE / "scope.yml"))
    ap.add_argument("--config", default=str(HERE / "config.yml"))
    args = ap.parse_args()
    cfg = yaml.safe_load(Path(args.config).read_text())
    scope = Scope.load(args.scope)
    engine._DIAG.clear()
    engine.configure(cfg.get("bedrock", {}))
    m = cfg.get("models", {})
    primary = os.environ.get("SAST_PRIMARY_MODEL") or m.get("primary")
    second = os.environ.get("SAST_SECOND_OPINION_MODEL") or m.get("second_opinion")

    scope.assert_authorized()            # pure check (sends no traffic) — refuse unless authorized + in-scope
    print(f"[assess] targets={scope.targets} safe_mode={scope.safe_mode} offline={OFFLINE}", file=sys.stderr)

    client = None if OFFLINE else engine.make_client()
    tools, impls, _ = http_tools(scope)

    candidates, statuses = load_candidates(scope, cfg)
    budget = cfg.get("max_triaged_findings", 200)
    print(f"[assess] {len(candidates)} candidate finding(s)", file=sys.stderr)

    # verify each candidate (parallel); the LLM may re-issue read-only requests via http_request
    def verify(f):
        role = "web_verifier"
        user = ("Verify this web finding. You MAY re-issue read-only requests via http_request to "
                "confirm reachability/impact (out-of-scope/destructive requests are refused).\n\n"
                + json.dumps({k: f[k] for k in ("id", "source", "rule_id", "title", "owasp", "cwe",
                                                "category", "severity", "location", "evidence")}, indent=2))
        return f["id"], _llm(client, primary, role, user, tools, impls, f["id"])

    verdicts = {}
    todo = candidates[:budget]
    if not OFFLINE and todo:
        with cf.ThreadPoolExecutor(max_workers=6) as ex:
            for fid, v in ex.map(lambda f: verify(f), todo):
                verdicts[fid] = v

    panel_sev = cfg.get("verification", {}).get("panel_min_severity", "high")
    oracle_cfg = cfg.get("oracle", {})
    for f in todo:
        v = verdicts.get(f["id"])
        panel_agree = None
        if not OFFLINE and v and v.get("is_true_positive") and sev_idx(f["severity"]) >= sev_idx(panel_sev):
            so = _llm(client, second, "web_verifier",
                      "SECOND OPINION — independently confirm or refute this finding (read-only http_request "
                      "allowed).\n\n" + json.dumps(f.get("location"), indent=2)
                      + "\n\nprimary reasoning: " + v.get("reasoning", ""), tools, impls, f["id"])
            if so:
                v["votes"] = [
                    {"model": primary, "is_true_positive": True,
                     "confidence": engine.clamp(v.get("confidence"), {"low", "medium", "high"}, "medium")},
                    {"model": second, "is_true_positive": bool(so.get("is_true_positive")),
                     "confidence": engine.clamp(so.get("confidence"), {"low", "medium", "high"}, "medium")}]
                panel_agree = bool(so.get("is_true_positive"))
        f["status"] = finalize(f, v, panel_agree)
        # dynamic exploit oracle (read-only) for confirmed, sufficiently-severe findings
        if (not OFFLINE and oracle_cfg.get("enabled", True) and f["status"] in ("confirmed", "new")
                and sev_idx(f["severity"]) >= sev_idx(oracle_cfg.get("min_severity", "medium"))):
            o = _llm(client, primary, "exploit_oracle",
                     "Demonstrate this finding's impact with READ-ONLY http_request calls only "
                     "(no writes/deletes). Report whether you observed it.\n\n"
                     + json.dumps({k: f[k] for k in ("location", "category", "title")}, indent=2)
                     + "\n\nverifier reasoning: " + (f.get("verdict") or {}).get("reasoning", ""),
                     tools, impls, f["id"])
            if o:
                f["oracle"] = {k: o.get(k) for k in O_KEYS if k in o}
                f["oracle"]["method"] = engine.clamp(o.get("method"),
                    {"reproduced", "observed", "static_only", "not_attempted"}, "static_only")
                f["oracle"]["validated"] = engine.as_bool(o.get("validated"))

    for f in candidates:
        if f["id"] not in {x["id"] for x in todo}:
            f["status"], f["verdict"] = "deferred", None

    summary, passed = synthesize(candidates, scope, cfg, statuses, primary)
    print(f"[assess] wrote reports/webassess-summary.json — {summary['totals']['by_status']} "
          f"· exploit_confirmed={summary['totals']['exploit_confirmed']} · requests={scope.request_count} "
          f"· gate {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
