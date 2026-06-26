#!/usr/bin/env python3
"""The only way webassess sends HTTP. Every request passes Scope.check() first, is rate-limited,
records redacted request/response evidence, and is bounded by the run budget. A pluggable transport
makes it fully testable offline (inject a fake; no real network)."""
from __future__ import annotations

import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from scope import Scope, ScopeError  # noqa: F401  (ScopeError re-exported for callers)

REDACT_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"}


@dataclass
class Response:
    status: int
    headers: dict
    text: str
    url: str
    method: str
    request_headers: dict = field(default_factory=dict)
    request_body: str | None = None
    error: str | None = None

    def redacted(self) -> dict:
        """Evidence safe to put in a report / hand to the LLM — secrets stripped."""
        def scrub(h):
            return {k: ("<redacted>" if k.lower() in REDACT_HEADERS else v) for k, v in (h or {}).items()}
        return {"method": self.method, "url": self.url, "status": self.status,
                "request_headers": scrub(self.request_headers),
                "response_headers": scrub(self.headers),
                "response_excerpt": (self.text or "")[:4000], "error": self.error}


class _ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-checks every 3xx redirect target against the scope BEFORE following it, so urllib can
    never be steered to an out-of-scope host (e.g. cloud metadata) via a Location header (#1)."""

    def __init__(self, scope: Scope):
        super().__init__()
        self._scope = scope

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if self._scope is not None and not self._scope.in_scope(newurl):
            raise ScopeError(f"refusing out-of-scope redirect to: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _urllib_transport(method, url, headers, body, timeout, scope=None):
    data = body.encode() if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=method.upper(), headers=headers or {})
    # Build a dedicated opener whose redirect handler re-validates each hop against the scope; do
    # NOT use the module-level urlopen, which silently follows redirects to arbitrary hosts.
    opener = urllib.request.build_opener(_ScopedRedirectHandler(scope))
    try:
        with opener.open(req, timeout=timeout) as r:
            # r.geturl() is the URL actually fetched (final hop after any redirects).
            return r.getcode(), dict(r.headers), r.read(200_000).decode("utf-8", "replace"), None, r.geturl()
    except urllib.error.HTTPError as e:  # 4xx/5xx are valid assessment signals, not errors
        return e.code, dict(e.headers or {}), (e.read(200_000).decode("utf-8", "replace")), None, e.geturl()
    except Exception as exc:
        return 0, {}, "", str(exc), url


class GuardedHTTPClient:
    def __init__(self, scope: Scope, transport=None, timeout=20):
        self.scope = scope
        self._transport = transport or _urllib_transport
        self.timeout = timeout
        self.history: list[Response] = []

    def request(self, method, url, headers=None, body=None, allow_state_change=False) -> Response:
        # SAFETY GATE — raises before anything is sent if unauthorized / out-of-scope / over budget.
        self.scope.check(method, url, allow_state_change=allow_state_change)
        if self.scope.rate_limit_per_sec > 0:
            time.sleep(1.0 / self.scope.rate_limit_per_sec)
        # The default transport needs the scope so its redirect handler can re-check each hop (#1).
        # Injected (test) transports keep the original 5-arg signature.
        if self._transport is _urllib_transport:
            result = self._transport(method, url, headers, body, self.timeout, self.scope)
        else:
            result = self._transport(method, url, headers, body, self.timeout)
        # transports may return the URL actually fetched (final hop) as a 5th element.
        if len(result) == 5:
            status, resp_headers, text, error, final_url = result
        else:
            status, resp_headers, text, error = result
            final_url = url
        r = Response(status=status, headers=resp_headers, text=text, url=final_url or url,
                     method=method.upper(), request_headers=headers or {}, request_body=body,
                     error=error)
        self.history.append(r)
        return r

    def get(self, url, **kw):
        return self.request("GET", url, **kw)
