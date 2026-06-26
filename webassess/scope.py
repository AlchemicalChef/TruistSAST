#!/usr/bin/env python3
"""Authorization + scope + safe-mode enforcement — the safety core of the web assessment.

A tool that sends live HTTP at an application MUST refuse anything that isn't explicitly authorized
and in-scope, BEFORE any request leaves the process. Everything in webassess routes through a
GuardedHTTPClient (httpclient.py) which consults a Scope loaded here. This module is pure (no
network) and is the most heavily tested part of the toolkit.

Rules enforced:
  * authorized:true + an authorization_ref + at least one target, or the run refuses to start.
  * every request host must match an allowed target; out_of_scope path globs are denied.
  * safe_mode (default) blocks destructive methods (DELETE, and any in `blocked_methods`) unless a
    caller explicitly opts in per-request — exploit confirmation must be read-only.
  * per-run request budget and wall-clock cap; per-second rate limit.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import threading
import time
from fnmatch import fnmatch
from urllib.parse import urlparse

import yaml


class ScopeError(Exception):
    """A request was refused by the scope/authorization/safe-mode policy."""


class BudgetError(ScopeError):
    """The per-run request or time budget was exhausted."""


DEFAULT_BLOCKED = ["DELETE"]
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
ALLOWED_SCHEMES = {"http", "https"}
SCHEME_DEFAULT_PORT = {"https": 443, "http": 80}


def _is_blocked_ip(ip_str: str) -> bool:
    """True if ip_str is an address that must NEVER be reached even if (mistakenly) allowlisted or
    reached via DNS rebinding: link-local / cloud metadata (169.254.0.0/16, fe80::/10), the
    unspecified address, and multicast. Private (RFC1918) and loopback are deliberately NOT blocked —
    this tool's targets ARE internal staging apps on private IPs, authorized by the explicit
    allowlist. The allowlist (not an IP-range blanket, and not live DNS) is the authorization
    boundary; the IP guard only stops the metadata-credential SSRF vector."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return ip.is_link_local or ip.is_unspecified or ip.is_multicast


class Scope:
    def __init__(self, cfg: dict):
        self.authorized = bool(cfg.get("authorized", False))
        self.authorized_by = cfg.get("authorized_by")
        self.authorization_ref = cfg.get("authorization_ref")
        self.targets = list(cfg.get("targets", []) or [])
        self.out_of_scope = list(cfg.get("out_of_scope", []) or [])
        self.safe_mode = bool(cfg.get("safe_mode", True))
        self.blocked_methods = {m.upper() for m in (cfg.get("blocked_methods") or DEFAULT_BLOCKED)}
        self.max_requests = int(cfg.get("max_requests", 2000))
        self.max_duration_seconds = int(cfg.get("max_duration_seconds", 1800))
        self.rate_limit_per_sec = float(cfg.get("rate_limit_per_sec", 5))
        # precompute allowed (scheme, host, port) triples from the target base URLs. A target with
        # no explicit port is normalized to its scheme default so it only matches that port (#4).
        self._allowed = set()
        for t in self.targets:
            u = urlparse(t if "://" in t else "https://" + t)
            if u.hostname:
                scheme = (u.scheme or "https").lower()
                port = u.port if u.port is not None else SCHEME_DEFAULT_PORT.get(scheme)
                self._allowed.add((scheme, u.hostname, port))
        self._count = 0
        self._start = None
        self._budget_lock = threading.Lock()

    # ---- construction -------------------------------------------------------
    @classmethod
    def load(cls, path) -> "Scope":
        cfg = yaml.safe_load(open(path).read()) or {}
        # env overrides for CI (never put secrets here — only flags/targets)
        if os.environ.get("WEBASSESS_TARGET"):
            cfg.setdefault("targets", []).append(os.environ["WEBASSESS_TARGET"])
        if os.environ.get("WEBASSESS_AUTHORIZED") == "1":
            cfg["authorized"] = True
        if os.environ.get("WEBASSESS_SAFE_MODE") == "0":
            cfg["safe_mode"] = False
        return cls(cfg)

    # ---- gates --------------------------------------------------------------
    def assert_authorized(self):
        if not self.authorized:
            raise ScopeError("refusing to run: scope.authorized is not true (record explicit authorization)")
        if not self.authorization_ref:
            raise ScopeError("refusing to run: scope.authorization_ref is required (ticket / owner sign-off)")
        if not self.targets:
            raise ScopeError("refusing to run: no in-scope targets configured")

    def in_scope(self, url: str) -> bool:
        u = urlparse(url)
        scheme = (u.scheme or "").lower()
        # default-deny any scheme outside http/https (#3)
        if scheme not in ALLOWED_SCHEMES:
            return False
        # the request scheme must match an allowed target's scheme (#3); port defaults to the
        # request scheme's default so a portless request matches a portless (normalized) target.
        req_port = u.port if u.port is not None else SCHEME_DEFAULT_PORT.get(scheme)
        host_ok = any(scheme == s and u.hostname == h and req_port == port
                      for (s, h, port) in self._allowed)
        if not host_ok:
            return False
        # Metadata-SSRF guard (#2). Block link-local/metadata IP LITERALS even if allowlisted by
        # mistake. Then a BEST-EFFORT rebinding check: if the host resolves, reject only when it
        # resolves to a metadata/link-local address. Resolution is NOT the authorization (the
        # allowlist is): a resolution failure, or a private/loopback result, is allowed — so scope
        # decisions stay deterministic (no network dependence) and internal staging targets work.
        host = u.hostname
        if _is_blocked_ip(host):
            return False
        try:
            infos = socket.getaddrinfo(host, None)
        except Exception:
            infos = []
        for info in infos:
            if _is_blocked_ip(info[4][0].split("%", 1)[0]):  # strip IPv6 scope id (fe80::1%eth0)
                return False
        # NOTE: full DNS-rebinding defense additionally requires pinning the validated IP at connect
        # time (the transport re-resolves). Documented residual.
        path = u.path or "/"
        return not any(fnmatch(path, g) for g in self.out_of_scope)

    def method_allowed(self, method: str) -> bool:
        if self.safe_mode and method.upper() in self.blocked_methods:
            return False
        return True

    def check(self, method: str, url: str, allow_state_change: bool = False):
        """Raise ScopeError/BudgetError if this request must not be sent. Increments the budget."""
        self.assert_authorized()
        if not self.in_scope(url):
            raise ScopeError(f"out of scope: {url}")
        if not self.method_allowed(method):
            raise ScopeError(f"safe_mode blocks method {method.upper()} on {url}")
        if self.safe_mode and method.upper() in STATE_CHANGING and not allow_state_change:
            # Read-only by default (#33): state-changing verbs are refused in safe_mode unless the
            # caller explicitly opts in per-request. The exploit oracle confirms via read, never
            # via write, so the LLM http_request tool (which never passes allow_state_change) is
            # read-only by contract.
            raise ScopeError(
                f"safe_mode is read-only: {method.upper()} on {url} requires allow_state_change=True")
        # Budget accounting must be atomic under parallel verify (#31).
        with self._budget_lock:
            if self._start is None:
                self._start = time.monotonic()
            if self._count >= self.max_requests:
                raise BudgetError(f"request budget exhausted ({self.max_requests})")
            if time.monotonic() - self._start > self.max_duration_seconds:
                raise BudgetError(f"time budget exhausted ({self.max_duration_seconds}s)")
            self._count += 1

    @property
    def request_count(self) -> int:
        return self._count
