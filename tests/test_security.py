"""Credential handling: hashed keys, fail-closed startup, explicit demo mode, expiry."""

import json

import pytest

from aiqf.api.app import create_app
from aiqf.scenarios import policies
from aiqf.security import ConfigurationError, KeyStore, create_key, digest

ROLES = set(policies()["access"])


def test_service_refuses_to_start_without_keys(platform, tmp_path, monkeypatch):
    monkeypatch.delenv("AIQF_API_KEYS_FILE", raising=False)
    monkeypatch.delenv("AIQF_AUTH_MODE", raising=False)
    with pytest.raises(ConfigurationError, match="No API keys configured"):
        create_app(platform["models"], str(tmp_path / "l.db"), platform["reports"])
    monkeypatch.setenv("AIQF_API_KEYS_FILE", str(tmp_path / "missing.json"))
    with pytest.raises(ConfigurationError):
        create_app(platform["models"], str(tmp_path / "l.db"), platform["reports"])


def test_demo_mode_is_explicit_and_reported(platform, tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    monkeypatch.setenv("AIQF_AUTH_MODE", "demo")
    with TestClient(create_app(platform["models"], str(tmp_path / "l.db"), platform["reports"])) as c:
        assert c.get("/health").json()["auth_mode"] == "demo"
    monkeypatch.setenv("AIQF_AUTH_MODE", "open")
    with pytest.raises(ConfigurationError, match="must be"):
        create_app(platform["models"], str(tmp_path / "l.db"), platform["reports"])


def test_key_file_stores_only_hashes_and_resolves(tmp_path):
    path = tmp_path / "keys.json"
    key, entry = create_key(path, "dr.ortiz", "reviewer", ROLES)
    raw = path.read_text()
    assert key not in raw and digest(key) in raw and key.startswith("aiqf_") and len(key) > 40
    store = KeyStore.from_file(path, ROLES)
    assert store.resolve(key).actor == "dr.ortiz"
    assert store.resolve(key + "x") is None and store.resolve("") is None and store.resolve("a" * 1000) is None


def test_expired_and_invalid_entries(tmp_path):
    path = tmp_path / "keys.json"
    key, _ = create_key(path, "old.user", "analyst", ROLES, expires="2020-01-01")
    assert KeyStore.from_file(path, ROLES).resolve(key) is None
    path.write_text(json.dumps([{"key_id": "x", "sha256": digest("k"), "actor": "a", "role": "superuser"}]))
    with pytest.raises(ConfigurationError, match="unknown role"):
        KeyStore.from_file(path, ROLES)
    path.write_text(json.dumps([{"key_id": "x", "sha256": "plaintext-key", "actor": "a", "role": "analyst"}]))
    with pytest.raises(ConfigurationError, match="invalid sha256"):
        KeyStore.from_file(path, ROLES)
    path.write_text("[]")
    with pytest.raises(ConfigurationError, match="no API keys"):
        KeyStore.from_file(path, ROLES)


@pytest.mark.parametrize("content, message", [
    ('{"key_id": "x"}', "JSON list"),
    ("not json", "not valid JSON"),
    (json.dumps([{"key_id": "x", "sha256": "a" * 64, "role": "analyst"}]), "actor"),
    (json.dumps([{"key_id": "x", "sha256": "a" * 64, "actor": "a", "role": "analyst"},
                 {"key_id": "y", "sha256": "a" * 64, "actor": "b", "role": "auditor"}]), "duplicates"),
    (json.dumps([{"key_id": "x", "sha256": "a" * 64, "actor": "a", "role": "analyst", "expires": "soon"}]), "expiry"),
])
def test_malformed_key_files_fail_with_a_clear_error(tmp_path, content, message):
    path = tmp_path / "keys.json"
    path.write_text(content)
    with pytest.raises(ConfigurationError, match=message):
        KeyStore.from_file(path, ROLES)
