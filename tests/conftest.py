import os
import tempfile
from pathlib import Path

import pytest

# Test-only signing keys: never touch the repository's secrets/ directory.
_KEYS = Path(tempfile.mkdtemp(prefix="aiqf-test-keys-"))
os.environ.setdefault("AIQF_CERT_SIGNING_KEY", str(_KEYS / "certification_ed25519.pem"))
os.environ.setdefault("AIQF_RECEIPT_KEY", str(_KEYS / "receipts_ed25519.pem"))
from aiqf.control.signing import Signer  # noqa: E402

Signer.load(os.environ["AIQF_RECEIPT_KEY"], create=True)

from aiqf.pipeline import build_all  # noqa: E402


@pytest.fixture(scope="session")
def platform(tmp_path_factory) -> dict[str, Path]:
    """Build the whole local platform once per test session (about 3 seconds)."""
    root = tmp_path_factory.mktemp("platform")
    paths = {"data": root / "data", "models": root / "models", "reports": root / "reports",
             "ledger": root / "governance.db"}
    paths["summary"] = build_all(paths["data"], paths["models"], paths["reports"], paths["ledger"])
    return paths


def write_keyfile(path: Path, keys: dict[str, list[str]]) -> Path:
    """Hashed key file for tests: {plaintext: [actor, role]} -> production-format entries."""
    import json

    from aiqf.security import digest

    path.write_text(json.dumps([{"key_id": f"test-{i}", "sha256": digest(k), "actor": a, "role": r}
                                for i, (k, (a, r)) in enumerate(keys.items())]))
    return path
