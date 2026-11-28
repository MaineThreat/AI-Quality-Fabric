import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest

# Test-only signing keys: never touch the repository's secrets/ directory.
_KEYS = Path(tempfile.mkdtemp(prefix="aiqf-test-keys-"))
os.environ.setdefault("AIQF_CERT_SIGNING_KEY", str(_KEYS / "certification_ed25519.pem"))
os.environ.setdefault("AIQF_RECEIPT_KEY", str(_KEYS / "receipts_ed25519.pem"))
from aiqf.control import certification  # noqa: E402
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


@pytest.fixture
def env(platform, tmp_path, monkeypatch):
    """An isolated copy of the certified models (so tests can tamper with them) and a fresh ledger."""
    models = tmp_path / "artifacts" / "models"
    shutil.copytree(platform["models"], models)
    shutil.copy(platform["models"].parent / certification.PUBKEY_FILE, models.parent / certification.PUBKEY_FILE)
    from test_execution_control import KEYS

    keys = KEYS | {"k-scoped": ["fin.analyst", "analyst"]}
    path = write_keyfile(tmp_path / "keys.json", keys)
    entries = json.loads(path.read_text())
    entries[-1]["scenarios"] = ["finance"]  # credential scoped to finance only
    path.write_text(json.dumps(entries))
    monkeypatch.setenv("AIQF_API_KEYS_FILE", str(path))
    return {"models": models, "tmp": tmp_path, "platform": platform}


@pytest.fixture
def keyed(env, monkeypatch):
    """A private receipt key + keyring for this test (rotation must not touch the shared test key)."""
    from test_execution_control import KEYS

    from aiqf.control import keyring

    sign = env["tmp"] / "signing"
    key = sign / "receipts_ed25519.pem"
    Signer.load(key, create=True)
    keyring.register(sign / "receipt_keyring.json", Signer.load(key), keyring.EPOCH)
    monkeypatch.setenv("AIQF_RECEIPT_KEY", str(key))
    keys = KEYS | {"k-scoped": ["fin.analyst", "analyst"], "k-exec": ["cro.adams", "executive"]}
    write_keyfile(env["tmp"] / "keys.json", keys)
    return env | {"key": key, "ring": sign / "receipt_keyring.json"}
