#!/usr/bin/env python3
"""Shared Bedrock engine for the SAST (sast/) and web-assessment (webassess/) pipelines.

Domain-agnostic LLM machinery — the tool-use loop, Bedrock client construction, retry with
exponential backoff, a content-addressed response cache, JSON extraction, and an operational
diagnostics channel. Both pipelines import this so they share ONE core (no duplication, and
webassess no longer reaches into sast/triage).

Offline is the caller's decision: pass client=None to run_agent and it returns "" without touching
Bedrock. Diagnostics accumulate in the shared `_DIAG` list (clear it at the start of each run).
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import sys
import tempfile
import time
from pathlib import Path

_BEDROCK_CFG: dict = {}     # retry/timeout config; set via configure()
_CACHE: dict = {}           # content-addressed response cache
_CACHE_PATH = None
_DIAG: list = []            # operational diagnostics (NOT findings)
CACHE_VERSION = "1"         # bump to invalidate the on-disk response cache


def configure(bedrock_cfg=None):
    """Set Bedrock retry/timeout config from a pipeline's config.yml `bedrock:` block."""
    global _BEDROCK_CFG
    _BEDROCK_CFG = bedrock_cfg or {}


def clamp(value, allowed, default=None):
    """Return value if it is in `allowed`, else `default`. An unhashable/uncomparable
    value (membership raises TypeError) degrades to `default` rather than crashing."""
    try:
        return value if value in allowed else default
    except TypeError:
        return default


def as_bool(value):
    """Coerce to bool: bool passes through; common truthy strings ('true'/'1'/'yes'/'y',
    case-insensitive) become True; everything else falls back to bool(value)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "y")
    return bool(value)


def record_diag(stage, dtype, detail, finding_id=None):
    _DIAG.append({"stage": stage, "type": dtype, "detail": str(detail)[:500], "finding_id": finding_id})


def make_client(bedrock_cfg=None):
    """Construct the Bedrock client. The caller handles offline (pass client=None to run_agent)."""
    from anthropic import AnthropicBedrock  # bedrock-runtime InvokeModel path
    # max_retries=0: _create_with_retry is the single backoff layer. The SDK's own
    # retries would compound with ours (~25 calls); disable them here. bedrock_cfg is
    # accepted for signature compatibility but retry config is read in _create_with_retry.
    return AnthropicBedrock(aws_region=os.environ.get("AWS_REGION", "us-east-1"),
                            max_retries=0)


def cache_load(path):
    global _CACHE, _CACHE_PATH
    _CACHE_PATH = path
    if path and Path(path).exists():
        try:
            _CACHE = json.loads(Path(path).read_text())
        except (json.JSONDecodeError, OSError):
            _CACHE = {}


def cache_save():
    if _CACHE_PATH:
        p = Path(_CACHE_PATH)
        p.parent.mkdir(parents=True, exist_ok=True)
        # Write to a unique temp file in the same dir then atomically replace, so a
        # SIGKILL mid-write can't leave a truncated (corrupt) cache file behind.
        fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=p.name + ".", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(json.dumps(_CACHE))
            os.replace(tmp, str(p))
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def _create_with_retry(client, kwargs):
    """messages.create with exponential backoff + jitter on throttling/timeout/5xx."""
    import anthropic
    retryable = (anthropic.RateLimitError, anthropic.APIConnectionError,
                 anthropic.APITimeoutError, anthropic.InternalServerError)
    n = max(0, int(_BEDROCK_CFG.get("max_retries", 4)))
    base = _BEDROCK_CFG.get("base_delay", 2.0)
    mx = _BEDROCK_CFG.get("max_delay", 30.0)
    for attempt in range(n + 1):
        try:
            return client.messages.create(**kwargs)
        except retryable:
            if attempt == n:
                raise
        except anthropic.APIStatusError as e:
            if attempt == n or getattr(e, "status_code", 0) not in (408, 409, 429, 500, 502, 503, 504, 529):
                raise
        time.sleep(min(mx, base * (2 ** attempt)) + random.uniform(0, 1))


def _block_to_dict(b):
    if b.type == "text":
        return {"type": "text", "text": b.text}
    if b.type == "tool_use":
        return {"type": "tool_use", "id": b.id, "name": b.name, "input": b.input}
    return None  # ignore thinking / other block types


def run_agent(client, model, system, user, tools, tool_impls, max_tokens=8000, max_iters=14, cache_salt="", label=""):
    """Manual tool-use loop with content-addressed caching + retry. Returns the model's final text
    (which carries a ```json block). client=None → "" (offline). A terminal Bedrock failure degrades
    to "" and records a diagnostic — it never aborts the run."""
    if client is None:
        return ""
    key = None
    if _CACHE_PATH:
        # Collision-resistant + version-aware key: a structured payload (not a string
        # join that could collide across field boundaries), keyed on everything that
        # changes the response, including the tool set.
        key = hashlib.sha256(
            json.dumps([CACHE_VERSION, system, model, user, cache_salt, max_tokens, tools or []],
                       sort_keys=True, default=str).encode()
        ).hexdigest()
        if key in _CACHE:
            return _CACHE[key]
    messages = [{"role": "user", "content": user}]
    final = ""
    last_stop_reason = None
    try:
        for _ in range(max_iters):
            kwargs = {"model": model, "max_tokens": max_tokens, "system": system, "messages": messages}
            if tools:  # omit entirely when empty — some endpoints reject tools=[]
                kwargs["tools"] = tools
            resp = _create_with_retry(client, kwargs)
            last_stop_reason = resp.stop_reason
            final = "".join(b.text for b in resp.content if b.type == "text")
            if resp.stop_reason != "tool_use":
                break
            messages.append({"role": "assistant",
                             "content": [d for b in resp.content if (d := _block_to_dict(b))]})
            results = []
            for b in resp.content:
                if b.type == "tool_use":
                    try:
                        out = tool_impls[b.name](**(b.input or {}))
                        err = False
                    except Exception as exc:  # surface tool errors to the model, don't crash
                        out, err = f"tool error: {exc}", True
                    results.append({"type": "tool_result", "tool_use_id": b.id,
                                    "content": str(out)[:20000], "is_error": err})
            messages.append({"role": "user", "content": results})
    except Exception as exc:  # retries exhausted / unexpected — degrade this one call
        print(f"[engine] agent call failed after retries: {exc}", file=sys.stderr)
        record_diag("llm", "agent_call_failed", f"{type(exc).__name__}: {exc}", label or None)
        return ""
    if last_stop_reason == "tool_use":
        # The loop exhausted max_iters while the model still wanted to call tools — the
        # text so far is empty/partial, not a real answer. Return it but DON'T cache it,
        # so a later run can retry instead of being served the bad result.
        record_diag("llm", "max_iters_exhausted", label)
        return final
    if key is not None:
        _CACHE[key] = final
    return final


def extract_json(text):
    """Pull the first fenced ```json block (or a bare top-level object/array) from model output."""
    if not text:
        return None
    m = re.search(r"```json\s*(.*?)```", text, re.S)
    blob = m.group(1) if m else text
    for candidate in (blob, *re.findall(r"(\{.*\}|\[.*\])", blob, re.S)):
        try:
            return json.loads(candidate)
        except (json.JSONDecodeError, TypeError):
            continue
    return None
