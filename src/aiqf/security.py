"""API credentials: hashed keys, fail-closed loading, explicit demo mode.

Production mode (default): keys are read from ``AIQF_API_KEYS_FILE``, a JSON list of entries
    {"key_id": "...", "sha256": "<hex of the full key>", "actor": "...", "role": "...", "expires": "YYYY-MM-DD"}
Only hashes are stored; the plaintext key is shown once by ``aiqf keys create``. If the file is
missing, empty or references an unknown role, the API refuses to start.

Demo mode: ``AIQF_AUTH_MODE=demo`` enables well-known demo keys for local walkthroughs only.
It must be chosen explicitly and is reported on ``/health``.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

DEMO_KEYS = {
    "demo-analyst": ("analyst.jones", "analyst"),
    "demo-service": ("scoring-service", "service"),
    "demo-reviewer": ("dr.ortiz", "reviewer"),
    "demo-reviewer-2": ("sqe.patel", "reviewer"),
    "demo-auditor": ("auditor.kim", "auditor"),
    "demo-risk-owner": ("sqe.novak", "risk_owner"),
    "demo-risk-owner-2": ("model.validation.lee", "risk_owner"),
    "demo-executive": ("cro.adams", "executive"),
}


class ConfigurationError(RuntimeError):
    """Raised at startup when credentials are missing or invalid (fail closed)."""


@dataclass(frozen=True)
class KeyEntry:
    key_id: str
    actor: str
    role: str
    expires: date | None = None
    scenarios: tuple[str, ...] | None = None  # credential scope; None = every scenario


def digest(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def new_key() -> str:
    return "aiqf_" + secrets.token_urlsafe(32)


class KeyStore:
    """Hashed key store. In ``keys`` mode the file is re-read whenever it changes, so revoking or expiring a
    credential (`aiqf keys revoke`) takes effect immediately - including between validation and execution."""

    def __init__(self, entries: dict[str, KeyEntry], mode: str, path: Path | None = None, roles: set[str] | None = None):
        self._by_hash = entries
        self.mode = mode
        self._path, self._roles = path, roles
        self._mtime = path.stat().st_mtime_ns if path and path.exists() else None

    def _refresh(self) -> None:
        if self._path is None:
            return
        try:
            mtime = self._path.stat().st_mtime_ns
        except FileNotFoundError:
            self._by_hash = {}  # key file removed: fail closed
            return
        if mtime != self._mtime:
            try:
                self._by_hash = KeyStore.from_file(self._path, self._roles or set())._by_hash
            except ConfigurationError:
                self._by_hash = {}  # unreadable / invalid after a change: fail closed until fixed
            self._mtime = mtime

    def active(self, key_id: str) -> bool:
        """Is this credential still valid right now (present, not revoked, not expired)?"""
        self._refresh()
        today = datetime.now(UTC).date()
        return any(e.key_id == key_id and (e.expires is None or e.expires >= today) for e in self._by_hash.values())

    def __len__(self) -> int:
        return len(self._by_hash)

    def resolve(self, presented: str) -> KeyEntry | None:
        if not presented or len(presented) > 256:
            return None
        self._refresh()
        entry = self._by_hash.get(digest(presented))
        if entry is None:
            return None
        if entry.expires and entry.expires < datetime.now(UTC).date():
            return None
        return entry

    @classmethod
    def from_environment(cls, roles: set[str]) -> KeyStore:
        mode = os.getenv("AIQF_AUTH_MODE", "keys")
        if mode == "demo":
            return cls({digest(k): KeyEntry(f"demo:{k}", a, r) for k, (a, r) in DEMO_KEYS.items()}, "demo")
        if mode != "keys":
            raise ConfigurationError(f"AIQF_AUTH_MODE must be 'keys' or 'demo', got '{mode}'")
        path = os.getenv("AIQF_API_KEYS_FILE")
        if not path or not Path(path).is_file():
            raise ConfigurationError(
                "No API keys configured: set AIQF_API_KEYS_FILE to a hashed key file (see `aiqf keys create`), "
                "or set AIQF_AUTH_MODE=demo explicitly for a local demonstration."
            )
        store = cls.from_file(Path(path), roles)
        return cls(store._by_hash, "keys", Path(path), roles)

    @classmethod
    def from_file(cls, path: Path, roles: set[str]) -> KeyStore:
        try:
            raw = json.loads(path.read_text() or "[]")
        except json.JSONDecodeError as exc:
            raise ConfigurationError(f"{path} is not valid JSON: {exc}") from exc
        if not isinstance(raw, list):
            raise ConfigurationError(f"{path} must contain a JSON list of key entries")
        entries: dict[str, KeyEntry] = {}
        for e in raw:
            if isinstance(e, dict) and e.get("revoked"):
                continue  # revoked credentials stay in the file for the record but never resolve
            if not isinstance(e, dict) or not all(isinstance(e.get(f), str) and e.get(f) for f in ("key_id", "actor")):
                raise ConfigurationError(f"key entry {e!r:.80} must have non-empty 'key_id' and 'actor'")
            if e.get("role") not in roles:
                raise ConfigurationError(f"key '{e.get('key_id')}' has unknown role '{e.get('role')}'")
            h = str(e.get("sha256", ""))
            if len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
                raise ConfigurationError(f"key '{e.get('key_id')}' has an invalid sha256 digest")
            if h in entries:
                raise ConfigurationError(f"key '{e['key_id']}' duplicates the hash of '{entries[h].key_id}'")
            try:
                exp = date.fromisoformat(e["expires"]) if e.get("expires") else None
            except ValueError as exc:
                raise ConfigurationError(f"key '{e['key_id']}' has an invalid expiry date") from exc
            scope = e.get("scenarios")
            if scope is not None and (not isinstance(scope, list) or not all(isinstance(x, str) for x in scope)):
                raise ConfigurationError(f"key '{e['key_id']}' has an invalid 'scenarios' scope")
            entries[h] = KeyEntry(e["key_id"], e["actor"], e["role"], exp, tuple(scope) if scope is not None else None)
        if not entries:
            raise ConfigurationError(f"{path} contains no API keys")
        return cls(entries, "keys")


def create_key(path: Path, actor: str, role: str, roles: set[str], expires: str | None = None,
               scenarios: list[str] | None = None) -> tuple[str, dict]:
    """Append a hashed entry to the key file and return (plaintext key, entry). The plaintext is not stored."""
    if role not in roles:
        raise ConfigurationError(f"unknown role '{role}', expected one of {sorted(roles)}")
    entries = json.loads(path.read_text() or "[]") if path.exists() else []
    key = new_key()
    entry = {"key_id": f"{role}-{secrets.token_hex(4)}", "sha256": digest(key), "actor": actor, "role": role}
    if expires:
        date.fromisoformat(expires)
        entry["expires"] = expires
    if scenarios:
        entry["scenarios"] = list(scenarios)
    entries.append(entry)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(entries, indent=2))
    os.chmod(path, 0o640)
    return key, entry


def revoke_key(path: Path, key_id: str, by: str, reason: str) -> dict:
    """Mark a credential revoked (kept in the file for the audit record). Running services pick it up on change."""
    entries = json.loads(path.read_text())
    for e in entries:
        if e.get("key_id") == key_id:
            e |= {"revoked": True, "revoked_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
                  "revoked_by": by, "revocation_reason": reason}
            path.write_text(json.dumps(entries, indent=2))
            return e
    raise ConfigurationError(f"no key '{key_id}' in {path}")
