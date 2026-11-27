from pathlib import Path

import pytest

from aiqf.pipeline import build_all


@pytest.fixture(scope="session")
def platform(tmp_path_factory) -> dict[str, Path]:
    """Build the whole local platform once per test session (about 3 seconds)."""
    root = tmp_path_factory.mktemp("platform")
    paths = {"data": root / "data", "models": root / "models", "reports": root / "reports",
             "ledger": root / "governance.db"}
    paths["summary"] = build_all(paths["data"], paths["models"], paths["reports"], paths["ledger"])
    return paths
