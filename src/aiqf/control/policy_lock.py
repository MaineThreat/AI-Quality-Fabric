"""Policy lock: the policy in force must be byte-identical to an explicitly approved version.

`aiqf policy lock --by <name>` records the SHA-256 of every policy file in config/policy.lock.json. Changing a
policy therefore needs two reviewable acts - editing the file and re-locking it - and CI fails if they disagree.
At T=0 the gate compares three things: the lock, the files on disk, and the policy the running process loaded at
start. Any mismatch is policy drift, and execution is refused."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path

from aiqf.control.signing import sha256
from aiqf.scenarios import ROOT

POLICY_FILES = ("config/policies.toml", "config/pathways.toml")


def lock_path() -> Path:
    return Path(os.getenv("AIQF_POLICY_LOCK", ROOT / "config" / "policy.lock.json"))


def current_hashes(root: Path = ROOT) -> dict[str, str]:
    return {f: sha256((root / f).read_bytes()) for f in POLICY_FILES}


def combined(hashes: dict[str, str]) -> str:
    return sha256("".join(f"{k}={hashes[k]}\n" for k in sorted(hashes)).encode())


def write_lock(by: str, root: Path = ROOT) -> dict:
    hashes = current_hashes(root)
    doc = {"files": hashes, "policy_sha256": combined(hashes), "locked_by": by,
           "locked_at": datetime.now(UTC).replace(microsecond=0).isoformat()}
    lock_path().write_text(json.dumps(doc, indent=2) + "\n")
    return doc


def read_lock() -> dict | None:
    p = lock_path()
    return json.loads(p.read_text()) if p.exists() else None


def status(effective: dict[str, str] | None = None, root: Path = ROOT) -> dict:
    """``effective``: hashes of the policy the running process loaded at start (None = not a running service)."""
    lock = read_lock()
    if lock is None:
        return {"ok": False, "reason": "no policy lock: run `aiqf policy lock --by <approver>`", "drift": []}
    now = current_hashes(root)
    drift = [f for f in POLICY_FILES if now.get(f) != lock["files"].get(f)]
    stale = [f for f in POLICY_FILES if effective is not None and effective.get(f) != lock["files"].get(f)]
    ok = not drift and not stale
    reason = ("policy files match the approved lock" if ok else
              f"policy drift: {', '.join(drift)} differ from the lock" if drift else
              f"running service loaded a policy that differs from the lock ({', '.join(stale)}); restart required")
    return {"ok": ok, "reason": reason, "drift": drift, "stale": stale, "policy_sha256": lock["policy_sha256"],
            "locked_by": lock.get("locked_by"), "locked_at": lock.get("locked_at")}
