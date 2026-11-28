"""Trust domains and the startup permission posture.

Five domains with different owners and different writers (docs/assurance/threat-model.md §2):

    secrets/trust/      PUBLIC trust anchors: certification public key, certificate revocations, receipt keyring.
                        Written only by the operator (CLI on the host); every service mounts it read-only.
    secrets/receipts/   receipt SIGNING key (private). Read by the API only.
    secrets/signing/    certification SIGNING key (private). Build/CI only; never mounted into a service.
    artifacts/models/   certified model artifacts. Written by the build only; services mount them read-only.
    state/              governance + receipt databases: the only thing a running service writes.

A trust anchor is never stored inside the tree it protects: whoever can replace a model must not also be able to
replace the key its certificate is checked against.

`posture()` refuses to start the service when a protected path has permissions that would let someone other than
its owner change it (or, for private keys and evidence, read it). Root bypasses permission bits, so the container
runs as a non-root user (checked in CI); the mode checks protect against every other local principal.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from aiqf.scenarios import ROOT

CERT_PUBLIC_KEY = "certification_ed25519.pub.pem"
CERT_REVOCATIONS = "revoked_certificates.json"
RECEIPT_KEYRING = "receipt_keyring.json"


def trust_dir() -> Path:
    return Path(os.getenv("AIQF_TRUST_DIR", ROOT / "secrets" / "trust"))


def cert_public_key_path() -> Path:
    return Path(os.getenv("AIQF_CERT_PUBLIC_KEY", trust_dir() / CERT_PUBLIC_KEY))


def revocations_path() -> Path:
    return trust_dir() / CERT_REVOCATIONS


def keyring_path() -> Path:
    return Path(os.getenv("AIQF_RECEIPT_KEYRING", trust_dir() / RECEIPT_KEYRING))


class UnsafePermissions(RuntimeError):
    """Raised at startup: a protected path could be changed (or read) by someone other than its owner."""


def _mode(p: Path) -> int:
    return stat.S_IMODE(p.stat().st_mode)


def _bad(p: Path, forbidden: int, what: str) -> list[str]:
    if not p.exists():
        return []
    m = _mode(p)
    if m & forbidden:
        return [f"{p} ({what}) has mode {m:04o}, which grants {forbidden & m:04o} it must not "
                f"(fix: chmod {m & ~forbidden:04o} {p})"]
    return []


GROUP_OR_WORLD_WRITE = 0o022
WORLD_ANY = 0o007


def posture(*, model_dir: Path, receipt_key: Path | None = None, api_keys: Path | None = None,
            state_files: tuple[Path, ...] = (), trust_files: tuple[Path, ...] = ()) -> list[str]:
    """Every permission problem found (empty list = safe)."""
    problems: list[str] = []
    # Model artifacts are executed (unpickled): nobody but their owner may change any file or directory in the tree.
    if model_dir.exists():
        problems += _bad(model_dir, GROUP_OR_WORLD_WRITE, "model artifact directory")
        for p in model_dir.rglob("*"):
            if not p.is_symlink():
                problems += _bad(p, GROUP_OR_WORLD_WRITE, "model artifact")
    # Trust anchors: replacing one would let a forged certificate or receipt verify.
    for p in trust_files:
        problems += _bad(p, GROUP_OR_WORLD_WRITE, "trust anchor")
        problems += _bad(p.parent, GROUP_OR_WORLD_WRITE, "trust anchor directory")
    # Private signing key: group may read (container access via a shared group), nobody else may read or write.
    if receipt_key is not None:
        problems += _bad(receipt_key, GROUP_OR_WORLD_WRITE | WORLD_ANY, "receipt signing key")
        problems += _bad(receipt_key.parent, GROUP_OR_WORLD_WRITE, "receipt signing key directory")
    if api_keys is not None:
        problems += _bad(api_keys, GROUP_OR_WORLD_WRITE, "API key hashes")
    # Evidence stores hold sealed inputs (personal data in a real deployment): no world access at all.
    for p in state_files:
        problems += _bad(p, WORLD_ANY, "governance / evidence store")
    return problems


def require_safe(**kw) -> None:
    problems = posture(**kw)
    if problems:
        raise UnsafePermissions("refusing to start: unsafe permissions on protected paths:\n  " + "\n  ".join(problems))


def private_file(path: Path, mode: int = 0o640) -> None:
    """Create-or-tighten a file the service owns (databases, backup copies)."""
    try:
        os.chmod(path, mode)
    except PermissionError:
        pass  # not the owner: posture() will report it if it is unsafe
