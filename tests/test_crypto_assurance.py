"""Cryptographic assurance: canonical form, key rotation, compromise revocation, receipt revocation, and an
independent verifier that shares no code with the platform."""

import importlib.util
import json
import math
import random
import shutil
import sqlite3
import subprocess
import sys
from datetime import UTC, date, datetime
from pathlib import Path

import numpy as np
import pytest
from test_execution_control import HIGH, LOW, H, client_for, predict

from aiqf.control import keyring
from aiqf.control.keyring import Keyring
from aiqf.control.receipts import ReceiptStore
from aiqf.control.signing import Signer, canonical, sha256
from aiqf.security import ConfigurationError

ROOT = Path(__file__).resolve().parents[1]
VERIFIER = ROOT / "scripts" / "verify_receipts.py"
spec = importlib.util.spec_from_file_location("verify_receipts", VERIFIER)
standalone = importlib.util.module_from_spec(spec)
spec.loader.exec_module(standalone)


def store_of(e) -> ReceiptStore:
    return ReceiptStore(e["models"].parent / "receipts.db", Signer.load(e["key"]))


# ---------------------------------------------------------------- canonical form (AIQF-C14N-1)
def _random_value(rng, depth=0):
    kinds = ["int", "float", "str", "bool", "none"] + (["list", "dict"] if depth < 3 else [])
    k = rng.choice(kinds)
    if k == "int":
        return rng.randint(-10**18, 10**18)
    if k == "float":
        return rng.choice([rng.uniform(-1e6, 1e6), rng.random() * 1e-300, 0.1 + 0.2, -0.0, 1e21, 123456789.0])
    if k == "str":
        return "".join(rng.choice("aZ09 _-\"\\\n\t/é€😀 ") for _ in range(rng.randint(0, 8)))
    if k == "bool":
        return rng.random() < 0.5
    if k == "none":
        return None
    if k == "list":
        return [_random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {_random_value(rng, 9) if False else f"k{rng.randint(0, 99)}{rng.choice('é😀z')}": _random_value(rng, depth + 1)
            for _ in range(rng.randint(0, 4))}


def test_canonical_form_is_stable_under_round_trip_and_matches_the_independent_implementation():
    rng = random.Random(20261128)
    for _ in range(2000):
        v = {"v": _random_value(rng)}
        c = canonical(v)
        assert canonical(json.loads(c)) == c, "re-serialising parsed content must give identical bytes"
        assert standalone.c14n(json.loads(c)) == c, "the independent verifier must produce identical bytes"
        assert c.isascii()


def test_canonical_form_golden_vector():
    """Pins the specification: any change to these bytes is a breaking change to every past signature."""
    doc = {"b": [1, 2.5, None, True], "a": "é", "c": {"z": 0.1, "y": -0.0}, "n": 10**20}
    assert canonical(doc) == b'{"a":"\\u00e9","b":[1,2.5,null,true],"c":{"y":-0.0,"z":0.1},"n":100000000000000000000}'
    assert sha256(canonical(doc)) == sha256(standalone.c14n(doc))


@pytest.mark.parametrize("bad", [float("nan"), math.inf, {1, 2}, object(), b"bytes"])
def test_canonical_form_rejects_ambiguous_values(bad):
    with pytest.raises((ValueError, TypeError)):
        canonical({"x": bad})


def test_canonical_form_fixes_the_representation_of_allowed_non_json_types():
    t = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
    assert canonical({"t": t, "d": date(2026, 1, 2)}) == b'{"d":"2026-01-02","t":"2026-11-28T12:00:00+00:00"}'
    assert canonical({"x": np.float64(0.25), "i": np.int64(3), "b": np.bool_(True)}) == b'{"b":true,"i":3,"x":0.25}'


# ---------------------------------------------------------------- rotation
def test_rotation_keeps_history_verifiable_and_needs_no_restart(keyed):
    with client_for(keyed) as c:
        first = predict(c).json()["receipt_id"]
        old_pem = keyed["key"].read_bytes()
        out = subprocess.run([sys.executable, "-m", "aiqf.cli", "receipts", "rotate-key", "--keyring",
                              str(keyed["ring"])], capture_output=True, text=True,
                             env={**__import__("os").environ, "AIQF_RECEIPT_KEY": str(keyed["key"])})
        assert out.returncode == 0, out.stderr
        assert keyed["key"].read_bytes() != old_pem, "the old private key is overwritten (destroyed)"
        second = predict(c).json()["receipt_id"]  # same process: picks up the new key on the next receipt
        r1, r2 = (c.get(f"/v1/receipts/{x}", headers=H["k-audit"]).json() for x in (first, second))
        assert r1["signer_key_id"] != r2["signer_key_id"]
        v = c.get("/v1/receipts/verify", headers=H["k-audit"]).json()
        assert v["valid"] and len(v["signed_by"]) == 2, v
        assert c.get(f"/v1/receipts/{first}/replay", headers=H["k-audit"]).json()["signature_valid"]
        ring = c.get("/v1/receipts/keyring", headers=H["k-audit"]).json()
        assert sum(1 for k in ring["keys"] if k["retired_at"]) == 1
    only_new = store_of(keyed).verify_chain(Signer.load(keyed["key"]).public)
    assert not only_new["valid"], "without the keyring the pre-rotation receipts cannot be verified"


def test_compromised_key_invalidates_only_receipts_signed_after_the_compromise(keyed):
    with client_for(keyed) as c:
        predict(c)
        boundary = datetime.now(UTC).isoformat(timespec="milliseconds")
        predict(c)
    kid = Signer.load(keyed["key"]).key_id
    ring_path = keyed["ring"]
    keyring.revoke(ring_path, kid, "2999-01-01T00:00:00+00:00", "test: no effect yet")
    assert store_of(keyed).verify_chain(Keyring.load(ring_path))["valid"]
    keyring.revoke(ring_path, kid, boundary, "HSM audit found key exfiltration")
    res = store_of(keyed).verify_chain(Keyring.load(ring_path))
    assert not res["valid"] and res["receipts"] >= 1 and "after its compromise" in " ".join(res["problems"])


def test_service_refuses_to_sign_with_a_key_the_keyring_does_not_trust(keyed):
    keyring.revoke(keyed["ring"], Signer.load(keyed["key"]).key_id, keyring.EPOCH, "compromised")
    from aiqf.api.app import create_app

    with pytest.raises(ConfigurationError, match="not an active key"):
        create_app(keyed["models"], str(keyed["tmp"] / "gov.db"), keyed["platform"]["reports"])


def test_back_dated_receipt_is_detected(keyed):
    with client_for(keyed) as c:
        predict(c)
        predict(c)
    st = store_of(keyed)
    with sqlite3.connect(st.path) as raw:  # an insider with the signing key forges a correctly signed, back-dated row
        raw.isolation_level = None
        raw.execute("BEGIN IMMEDIATE")
        st.append(raw, "main", {"action": "predict", "outcome": "released", "scenario": "healthcare",
                                "subject": "forged", "ended_at": "2020-01-01T00:00:00.000+00:00"})
        raw.execute("COMMIT")
    res = st.verify_chain(Keyring.load(keyed["ring"]))
    assert not res["valid"] and "backwards" in " ".join(res["problems"])


# ---------------------------------------------------------------- receipt revocation
def test_receipt_revocation_is_itself_a_gated_signed_receipt(keyed):
    with client_for(keyed) as c:
        target = predict(c, HIGH).json()["receipt_id"]
        why = {"reason": "issued on a certificate later found defective"}
        assert c.post(f"/v1/receipts/{target}/revoke", json=why, headers=H["k-rev"]).status_code == 403
        r = c.post(f"/v1/receipts/{target}/revoke", json=why, headers={"X-API-Key": "k-exec"})
        assert r.status_code == 200, r.text
        rev = r.json()["receipt_id"]
        again = c.post(f"/v1/receipts/{target}/revoke", json=why, headers={"X-API-Key": "k-exec"})
        assert again.status_code == 409 and "already revoked" in again.json()["detail"]
        meta = c.post(f"/v1/receipts/{rev}/revoke", json=why, headers={"X-API-Key": "k-exec"})
        assert meta.status_code == 409
        v = c.get("/v1/receipts/verify", headers=H["k-audit"]).json()
        assert v["valid"] and v["revoked_receipts"] == {target: rev}
        rep = c.get(f"/v1/receipts/{target}/replay", headers=H["k-audit"]).json()
        assert rep["revoked"] and rep["revoked_by_receipt"] == rev and rep["signature_valid"]
        original = c.get(f"/v1/receipts/{target}", headers=H["k-audit"]).json()
        assert original["outcome"] == "released", "revocation appends; it never edits the original"


# ---------------------------------------------------------------- independent verification
def _export(e, out):
    r = subprocess.run([sys.executable, "-m", "aiqf.cli", "--models", str(e["models"]), "receipts", "export",
                        "--db", str(e["models"].parent / "receipts.db"), "--keyring", str(e["ring"]),
                        "--out", str(out)], capture_output=True, text=True,
                       env={**__import__("os").environ, "AIQF_RECEIPT_KEY": str(e["key"])})
    assert r.returncode == 0, r.stderr


def _verify(bundle, *extra):
    # -I: isolated mode - the verifier cannot import the aiqf package even by accident
    return subprocess.run([sys.executable, "-I", str(VERIFIER), str(bundle), *extra], capture_output=True, text=True)


def test_standalone_verifier_shares_no_code_with_the_platform():
    src = VERIFIER.read_text()
    assert "import aiqf" not in src and "from aiqf" not in src


def test_standalone_verifier_accepts_a_genuine_bundle_across_a_rotation(keyed, tmp_path):
    with client_for(keyed) as c:
        predict(c, HIGH)
        keyring.rotate(keyed["key"], keyed["ring"])
        predict(c, LOW)
    _export(keyed, tmp_path / "bundle")
    r = _verify(tmp_path / "bundle", "--trusted-keyring", str(keyed["ring"]))
    assert r.returncode == 0, r.stdout
    res = json.loads(r.stdout)
    assert res["valid"] and len(res["signed_by"]) == 2 and not res["warnings"]
    head = res["head_hash"]
    assert _verify(tmp_path / "bundle", "--expect-head", head).returncode == 0
    assert _verify(tmp_path / "bundle", "--expect-head", "f" * 64).returncode == 1


def _tamper(bundle: Path, fn, refresh_manifest=True):
    lines = (bundle / "receipts.jsonl").read_text().splitlines()
    lines = fn(lines)
    text = "\n".join(lines) + "\n"
    (bundle / "receipts.jsonl").write_text(text)
    if refresh_manifest:  # a careful attacker also fixes the manifest
        m = json.loads((bundle / "manifest.json").read_text())
        m["files"]["receipts.jsonl"] = sha256(text.encode())
        m["receipts"] = len(lines)
        m["head_hash"] = json.loads(lines[-1])["receipt_hash"]
        (bundle / "manifest.json").write_text(json.dumps(m))


def _edit_score(lines):
    r = json.loads(lines[0])
    r["body"]["result"]["results"][0]["score"] = 0.001
    lines[0] = json.dumps(r)
    return lines


@pytest.mark.parametrize("attack, expect", [
    (_edit_score, "content altered"),
    (lambda ls: ls[:1] + ls[2:], "chain link broken"),
    (lambda ls: [ls[1], ls[0], *ls[2:]], "chain link broken"),
])
def test_standalone_verifier_detects_tampering(keyed, tmp_path, attack, expect):
    with client_for(keyed) as c:
        for _ in range(3):
            predict(c, HIGH)
    bundle = tmp_path / "b"
    _export(keyed, bundle)
    _tamper(bundle, attack)
    r = _verify(bundle, "--trusted-keyring", str(keyed["ring"]))
    assert r.returncode == 1 and expect in r.stdout


def test_standalone_verifier_detects_truncation_and_untrusted_keys(keyed, tmp_path):
    with client_for(keyed) as c:
        predict(c)
        predict(c)
    bundle = tmp_path / "b"
    _export(keyed, bundle)
    good_head = json.loads((bundle / "manifest.json").read_text())["head_hash"]
    trunc = tmp_path / "t"
    shutil.copytree(bundle, trunc)
    dropped = []

    def drop_last(ls):
        dropped.append(json.loads(ls[-1])["receipt_id"])
        return ls[:-1]

    _tamper(trunc, drop_last)  # drop the newest receipt and fix the manifest...
    assert _verify(trunc, "--trusted-keyring", str(keyed["ring"])).returncode == 1, "...its orphaned sealed input"
    sealed = [x for x in (trunc / "sealed_inputs.jsonl").read_text().splitlines()
              if x and json.loads(x)["receipt_id"] not in dropped]
    (trunc / "sealed_inputs.jsonl").write_text("\n".join(sealed) + "\n")  # ...and remove that too:
    m = json.loads((trunc / "manifest.json").read_text())
    m["files"]["sealed_inputs.jsonl"] = sha256((trunc / "sealed_inputs.jsonl").read_bytes())
    (trunc / "manifest.json").write_text(json.dumps(m))  # a consistent truncated prefix: only the head catches it
    assert _verify(trunc, "--trusted-keyring", str(keyed["ring"])).returncode == 0
    assert _verify(trunc, "--trusted-keyring", str(keyed["ring"]), "--expect-head", good_head).returncode == 1
    other = tmp_path / "other_ring.json"
    keyring.register(other, Signer.generate(), keyring.EPOCH)
    r = _verify(bundle, "--trusted-keyring", str(other))
    assert r.returncode == 1 and "not in the trusted keyring" in r.stdout
    unsealed = tmp_path / "u"
    shutil.copytree(bundle, unsealed)
    (unsealed / "manifest.json").write_text("{}")
    assert _verify(unsealed).returncode == 2


def test_init_secrets_force_rotates_the_receipt_key_instead_of_orphaning_history(tmp_path):
    from aiqf.bootstrap import init_secrets

    init_secrets(tmp_path)
    key, ring = tmp_path / "secrets/receipts/receipts_ed25519.pem", tmp_path / "secrets/trust/receipt_keyring.json"
    first = Signer.load(key).key_id
    assert not (tmp_path / "secrets/signing/receipts_ed25519.pem").exists(), "kept apart from the certification key"
    init_secrets(tmp_path)  # idempotent
    assert Signer.load(key).key_id == first and len(json.loads(ring.read_text())["keys"]) == 1
    init_secrets(tmp_path, force=True)
    doc = json.loads(ring.read_text())
    assert Signer.load(key).key_id != first and len(doc["keys"]) == 2
    old = next(k for k in doc["keys"] if k["key_id"] == first)
    assert old["retired_at"] and Keyring.load(ring).active() == [Signer.load(key).key_id]


def test_init_secrets_leaves_no_credential_world_readable_and_no_anchor_writable(tmp_path):
    import os
    import stat

    from aiqf.bootstrap import init_secrets

    init_secrets(tmp_path)
    sec = tmp_path / "secrets"
    for p in [*sec.rglob("*"), tmp_path / ".env"]:
        if p.is_file() and p.parent.name != "trust":
            assert stat.S_IMODE(p.stat().st_mode) & 0o007 == 0, f"{p} is world-accessible"
    for p in (sec / "trust").iterdir():
        assert stat.S_IMODE(p.stat().st_mode) & 0o022 == 0, f"trust anchor {p} is group/world-writable"
    assert stat.S_IMODE((sec / "signing").stat().st_mode) == 0o700
    assert stat.S_IMODE((sec / "signing" / "certification_ed25519.pem").stat().st_mode) == 0o600
    env = dict(line.split("=", 1) for line in (tmp_path / ".env").read_text().splitlines() if "=" in line)
    assert env["AIQF_UID"] == str(os.getuid()) and env["AIQF_GID"] == str(os.getgid())
    assert not any(p.name == "certification_ed25519.pem" for p in (sec / "receipts").iterdir())

