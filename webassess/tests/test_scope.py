import socket

import pytest

import scope as scope_mod
from scope import BudgetError, Scope, ScopeError


@pytest.fixture(autouse=True)
def _fake_dns(monkeypatch):
    """Resolve test hostnames to a public IP so in_scope's internal-IP guard (#2) does not reject
    them, and so tests never depend on real DNS. IP-literal hosts skip resolution entirely."""
    def fake_getaddrinfo(host, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
    monkeypatch.setattr(scope_mod.socket, "getaddrinfo", fake_getaddrinfo)


def mkscope(**kw):
    base = {"authorized": True, "authorization_ref": "TICKET-1", "authorized_by": "appsec",
            "targets": ["https://staging.app.internal"], "safe_mode": True,
            "max_requests": 5, "rate_limit_per_sec": 0}
    base.update(kw)
    return Scope(base)


# ---- authorization gate -----------------------------------------------------
def test_refuses_without_authorization():
    with pytest.raises(ScopeError):
        Scope({"authorized": False, "targets": ["https://x"]}).assert_authorized()


def test_refuses_without_ref():
    with pytest.raises(ScopeError):
        Scope({"authorized": True, "targets": ["https://x"]}).assert_authorized()


def test_refuses_without_targets():
    with pytest.raises(ScopeError):
        Scope({"authorized": True, "authorization_ref": "T-1"}).assert_authorized()


def test_authorized_ok():
    mkscope().assert_authorized()  # no raise


# ---- in_scope ---------------------------------------------------------------
def test_in_scope_host_allowlist():
    s = mkscope()
    assert s.in_scope("https://staging.app.internal/users")
    assert not s.in_scope("https://evil.com/users")
    assert not s.in_scope("https://staging.app.internal.evil.com/")  # suffix trick rejected


def test_out_of_scope_paths_denied():
    s = mkscope(out_of_scope=["/admin/delete*", "/logout*"])
    assert not s.in_scope("https://staging.app.internal/admin/delete?id=1")
    assert not s.in_scope("https://staging.app.internal/logout")
    assert s.in_scope("https://staging.app.internal/admin/users")


def test_port_matters():
    s = Scope({"authorized": True, "authorization_ref": "T", "targets": ["https://h.internal:8443"]})
    assert s.in_scope("https://h.internal:8443/x")
    assert not s.in_scope("https://h.internal/x")  # different (default) port


# ---- safe mode / methods ----------------------------------------------------
def test_safe_mode_blocks_delete():
    assert mkscope(safe_mode=True).method_allowed("DELETE") is False
    assert mkscope(safe_mode=True).method_allowed("GET") is True
    assert mkscope(safe_mode=True).method_allowed("POST") is True


def test_unsafe_mode_allows_delete():
    assert mkscope(safe_mode=False).method_allowed("DELETE") is True


# ---- check() = the per-request gate -----------------------------------------
def test_check_out_of_scope_raises_and_no_budget_spent():
    s = mkscope()
    with pytest.raises(ScopeError):
        s.check("GET", "https://evil.com/")
    assert s.request_count == 0


def test_check_blocked_method_raises():
    with pytest.raises(ScopeError):
        mkscope().check("DELETE", "https://staging.app.internal/x")


def test_budget_enforced():
    s = mkscope(max_requests=3)
    for _ in range(3):
        s.check("GET", "https://staging.app.internal/x")
    with pytest.raises(BudgetError):
        s.check("GET", "https://staging.app.internal/x")
    assert s.request_count == 3


# ---- scheme enforcement (#3) ------------------------------------------------
def test_scheme_must_match_target():
    s = mkscope()  # https-only target
    assert s.in_scope("https://staging.app.internal/x")
    assert not s.in_scope("http://staging.app.internal/x")  # http on an https-only target


def test_non_http_schemes_denied():
    s = mkscope()
    assert not s.in_scope("file:///etc/passwd")
    assert not s.in_scope("gopher://staging.app.internal/")
    assert not s.in_scope("ftp://staging.app.internal/")


# ---- portless target normalized to scheme default (#4) ----------------------
def test_portless_https_target_does_not_match_other_port():
    s = mkscope()  # https://staging.app.internal -> normalized to :443
    assert s.in_scope("https://staging.app.internal/x")        # implicit 443
    assert s.in_scope("https://staging.app.internal:443/x")    # explicit default
    assert not s.in_scope("https://staging.app.internal:8080/x")


# ---- internal-IP / metadata guard (#2) --------------------------------------
def test_ip_literal_metadata_rejected():
    s = Scope({"authorized": True, "authorization_ref": "T",
               "targets": ["http://169.254.169.254"]})
    assert not s.in_scope("http://169.254.169.254/latest/meta-data/")


def test_ip_literal_loopback_allowed_when_listed():
    # loopback is a legitimate explicit local-testing target — the allowlist authorizes it.
    s = Scope({"authorized": True, "authorization_ref": "T", "targets": ["http://127.0.0.1"]})
    assert s.in_scope("http://127.0.0.1/x")


def test_ip_literal_private_allowed_when_listed():
    # private/RFC1918 is the COMMON case (internal staging) — authorized by the allowlist, not blocked.
    s = Scope({"authorized": True, "authorization_ref": "T", "targets": ["http://10.0.0.5"]})
    assert s.in_scope("http://10.0.0.5/x")


def test_hostname_resolving_to_internal_rejected(monkeypatch):
    def internal_dns(host, *a, **k):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
    monkeypatch.setattr(scope_mod.socket, "getaddrinfo", internal_dns)
    s = mkscope()
    assert not s.in_scope("https://staging.app.internal/x")


def test_resolution_failure_allows(monkeypatch):
    # Resolution is best-effort, NOT the authorization: a non-resolvable (or internal-only-DNS)
    # allowlisted host must stay in scope, and scope decisions must not depend on live DNS.
    def boom(host, *a, **k):
        raise socket.gaierror("no such host")
    monkeypatch.setattr(scope_mod.socket, "getaddrinfo", boom)
    s = mkscope()
    assert s.in_scope("https://staging.app.internal/x")


# ---- read-only-by-default for state-changing verbs (#33) --------------------
def test_safe_mode_state_change_requires_optin():
    s = mkscope()
    with pytest.raises(ScopeError):
        s.check("POST", "https://staging.app.internal/login")  # no allow_state_change
    assert s.request_count == 0
    s.check("POST", "https://staging.app.internal/login", allow_state_change=True)  # opt-in OK
    assert s.request_count == 1


def test_unsafe_mode_allows_state_change_without_optin():
    s = mkscope(safe_mode=False)
    s.check("POST", "https://staging.app.internal/login")  # no raise
    assert s.request_count == 1


def test_env_overrides(monkeypatch, tmp_path):
    p = tmp_path / "scope.yml"
    p.write_text("authorized: false\nauthorization_ref: T-9\ntargets: []\n")
    monkeypatch.setenv("WEBASSESS_AUTHORIZED", "1")
    monkeypatch.setenv("WEBASSESS_TARGET", "https://staging.app.internal")
    s = Scope.load(str(p))
    s.assert_authorized()  # env flipped authorized + added the target
    assert s.in_scope("https://staging.app.internal/")
