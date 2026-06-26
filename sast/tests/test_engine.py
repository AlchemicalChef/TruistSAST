"""Hermetic unit tests for the shared engine helpers, atomic cache, and cache key.

No Bedrock client is constructed — these exercise pure helpers and on-disk cache only.
conftest.py puts the repo root on sys.path so `import engine` resolves.
"""
import json

import engine


# --- clamp() -----------------------------------------------------------------

def test_clamp_value_in_set():
    assert engine.clamp("a", {"a", "b"}) == "a"
    assert engine.clamp(2, [1, 2, 3]) == 2


def test_clamp_value_out_of_set_returns_default():
    assert engine.clamp("z", {"a", "b"}) is None
    assert engine.clamp("z", {"a", "b"}, default="a") == "a"


def test_clamp_explicit_default():
    assert engine.clamp(99, (1, 2, 3), default=1) == 1


def test_clamp_unhashable_value_degrades_to_default():
    # `[] in <set>` raises TypeError; clamp must swallow it and return default.
    assert engine.clamp([], {("a",), ("b",)}, default="fallback") == "fallback"


# --- as_bool() ---------------------------------------------------------------

def test_as_bool_true_false_passthrough():
    assert engine.as_bool(True) is True
    assert engine.as_bool(False) is False


def test_as_bool_truthy_strings():
    assert engine.as_bool("true") is True
    assert engine.as_bool("TRUE") is True
    assert engine.as_bool("1") is True
    assert engine.as_bool("yes") is True
    assert engine.as_bool("y") is True


def test_as_bool_no_and_other_strings():
    assert engine.as_bool("no") is False
    assert engine.as_bool("false") is False
    assert engine.as_bool("") is False


def test_as_bool_none_and_int():
    assert engine.as_bool(None) is False
    assert engine.as_bool(1) is True
    assert engine.as_bool(0) is False


# --- cache_save() atomicity --------------------------------------------------

def test_cache_save_writes_atomically_and_valid_json(tmp_path, monkeypatch):
    cache_file = tmp_path / "cache.json"
    payload = {"k1": "v1", "k2": "v2"}
    monkeypatch.setattr(engine, "_CACHE_PATH", str(cache_file))
    monkeypatch.setattr(engine, "_CACHE", dict(payload))

    engine.cache_save()

    # The cache file survives and is valid JSON with the expected content.
    assert cache_file.exists()
    assert json.loads(cache_file.read_text()) == payload
    # No leftover temp files in the directory.
    assert [p.name for p in tmp_path.iterdir()] == ["cache.json"]


def test_cache_save_replaces_existing_file(tmp_path, monkeypatch):
    cache_file = tmp_path / "cache.json"
    cache_file.write_text(json.dumps({"old": "data"}))
    monkeypatch.setattr(engine, "_CACHE_PATH", str(cache_file))
    monkeypatch.setattr(engine, "_CACHE", {"new": "data"})

    engine.cache_save()

    assert json.loads(cache_file.read_text()) == {"new": "data"}


# --- cache key sensitivity to tools ------------------------------------------

def _cache_key(system, model, user, cache_salt, max_tokens, tools):
    """Mirror the key computation in run_agent so we can assert on it directly."""
    import hashlib
    return hashlib.sha256(
        json.dumps([engine.CACHE_VERSION, system, model, user, cache_salt, max_tokens, tools or []],
                   sort_keys=True, default=str).encode()
    ).hexdigest()


def test_cache_key_changes_when_tools_change():
    base = dict(system="s", model="m", user="u", cache_salt="", max_tokens=8000)
    key_no_tools = _cache_key(tools=None, **base)
    key_with_tools = _cache_key(tools=[{"name": "search"}], **base)
    key_other_tools = _cache_key(tools=[{"name": "fetch"}], **base)

    assert key_no_tools != key_with_tools
    assert key_with_tools != key_other_tools


def test_cache_key_stable_for_identical_inputs():
    args = dict(system="s", model="m", user="u", cache_salt="x", max_tokens=4000,
                tools=[{"name": "search"}])
    assert _cache_key(**args) == _cache_key(**args)
