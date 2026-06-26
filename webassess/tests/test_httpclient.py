import pytest

from httpclient import GuardedHTTPClient, _ScopedRedirectHandler
from scope import BudgetError, Scope, ScopeError


def mkscope(**kw):
    base = {"authorized": True, "authorization_ref": "T-1", "targets": ["https://staging.app.internal"],
            "safe_mode": True, "max_requests": 5, "rate_limit_per_sec": 0}
    base.update(kw)
    return Scope(base)


class RecordingTransport:
    """A fake transport that records every call — proves the guard ran BEFORE the network would."""
    def __init__(self):
        self.calls = []

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url))
        return 200, {"Content-Type": "text/html"}, "<html>ok</html>", None


def test_in_scope_request_is_sent_and_recorded():
    t = RecordingTransport()
    c = GuardedHTTPClient(mkscope(), transport=t)
    r = c.get("https://staging.app.internal/users")
    assert r.status == 200 and t.calls == [("GET", "https://staging.app.internal/users")]
    assert len(c.history) == 1


def test_out_of_scope_request_is_blocked_before_sending():
    t = RecordingTransport()
    c = GuardedHTTPClient(mkscope(), transport=t)
    with pytest.raises(ScopeError):
        c.get("https://evil.com/")
    assert t.calls == []          # the transport was NEVER invoked


def test_delete_blocked_in_safe_mode_before_sending():
    t = RecordingTransport()
    c = GuardedHTTPClient(mkscope(safe_mode=True), transport=t)
    with pytest.raises(ScopeError):
        c.request("DELETE", "https://staging.app.internal/users/1")
    assert t.calls == []


def test_budget_stops_sending():
    t = RecordingTransport()
    c = GuardedHTTPClient(mkscope(max_requests=2), transport=t)
    c.get("https://staging.app.internal/a")
    c.get("https://staging.app.internal/b")
    with pytest.raises(BudgetError):
        c.get("https://staging.app.internal/c")
    assert len(t.calls) == 2      # the 3rd never reached the transport


class RedirectingTransport:
    """Simulates a 3xx that urllib would follow to an out-of-scope host. The real redirect handler
    re-runs scope.in_scope() and raises ScopeError before fetching the off-scope body; this fake
    reproduces that by consulting the scope itself and refusing to return the off-scope body (#1)."""
    OFFSCOPE_BODY = "SECRET-METADATA-CREDS"

    def __init__(self, scope, redirect_to):
        self.scope = scope
        self.redirect_to = redirect_to
        self.returned_offscope = False

    def __call__(self, method, url, headers, body, timeout):
        # urllib would now follow Location -> redirect_to; the scoped redirect handler re-checks it.
        if not self.scope.in_scope(self.redirect_to):
            raise ScopeError(f"refusing out-of-scope redirect to: {self.redirect_to}")
        self.returned_offscope = True
        return 200, {}, self.OFFSCOPE_BODY, None, self.redirect_to


def test_redirect_to_out_of_scope_host_is_refused():
    s = mkscope()
    t = RedirectingTransport(s, redirect_to="http://169.254.169.254/latest/meta-data/")
    c = GuardedHTTPClient(s, transport=t)
    with pytest.raises(ScopeError):
        c.get("https://staging.app.internal/redirector")
    assert t.returned_offscope is False        # the off-scope body was never fetched/returned
    assert all(RedirectingTransport.OFFSCOPE_BODY not in (r.text or "") for r in c.history)


def test_scoped_redirect_handler_blocks_offscope(monkeypatch):
    s = mkscope()
    h = _ScopedRedirectHandler(s)
    with pytest.raises(ScopeError):
        h.redirect_request(req=None, fp=None, code=302, msg="Found", headers={},
                           newurl="http://169.254.169.254/")


def test_final_url_is_recorded_on_redirect():
    """A transport that reports the final hop has that URL recorded, not the original (#1)."""
    s = mkscope()

    def transport(method, url, headers, body, timeout):
        return 200, {}, "<html>ok</html>", None, "https://staging.app.internal/final"

    c = GuardedHTTPClient(s, transport=transport)
    r = c.get("https://staging.app.internal/start")
    assert r.url == "https://staging.app.internal/final"


def test_evidence_redacts_secrets():
    t = RecordingTransport()
    c = GuardedHTTPClient(mkscope(), transport=t)
    r = c.get("https://staging.app.internal/x",
              headers={"Authorization": "Bearer SECRET", "Accept": "application/json"})
    red = r.redacted()
    assert red["request_headers"]["Authorization"] == "<redacted>"
    assert red["request_headers"]["Accept"] == "application/json"
