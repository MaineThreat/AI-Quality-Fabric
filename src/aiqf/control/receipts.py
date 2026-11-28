"""Decision receipts: the proof artifact created at the execution boundary.

A receipt is not a log line written after the fact. The gate creates it when it decides whether an action may
be released, and the action is only performed if the receipt says "released". Each receipt is:

  * complete - start/end time, operator identity/role/credential, scenario, subject, model + certificate,
    policy hash, canonical input hash, every gate check with its outcome, and the released result;
  * signed   - Ed25519 over the receipt hash, so anyone with the public key can verify it;
  * chained  - each receipt hash covers the previous one, so deletion or reordering is detectable;
  * separate - stored in its own database, independent of the application's audit ledger and logs;
  * replayable - the canonical input is sealed alongside, so the decision can be recomputed and compared.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path

from aiqf.control.signing import Signer, canonical, sha256, verify

GENESIS = "0" * 64
SCHEMAS = ("main", "rc")  # the only aliases a receipt store is ever addressed by (own connection / ATTACHed)


def _schema(schema: str) -> str:
    if schema not in SCHEMAS:
        raise ValueError(f"invalid receipt-store schema alias {schema!r}")
    return schema

SCHEMA = """
CREATE TABLE IF NOT EXISTS receipts (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  receipt_id TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  action TEXT NOT NULL,
  outcome TEXT NOT NULL,
  scenario TEXT,
  subject TEXT,
  body TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  receipt_hash TEXT NOT NULL,
  signature TEXT NOT NULL,
  signer_key_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sealed_inputs (
  receipt_id TEXT PRIMARY KEY,
  input_sha256 TEXT NOT NULL,
  canonical_input TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS chain_lock (id INTEGER PRIMARY KEY CHECK (id = 1), n INTEGER NOT NULL);
INSERT OR IGNORE INTO chain_lock VALUES (1, 0);
CREATE TABLE IF NOT EXISTS idempotency (
  key_id TEXT NOT NULL,
  idem_key TEXT NOT NULL,
  input_sha256 TEXT NOT NULL,
  receipt_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (key_id, idem_key)
);
CREATE TRIGGER IF NOT EXISTS receipts_no_update BEFORE UPDATE ON receipts
BEGIN SELECT RAISE(ABORT, 'receipts are append-only'); END;
CREATE TRIGGER IF NOT EXISTS receipts_no_delete BEFORE DELETE ON receipts
BEGIN SELECT RAISE(ABORT, 'receipts are append-only'); END;
"""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


class ReceiptStore:
    def __init__(self, path: str | Path, signer: Signer, readonly: bool = False):
        """``readonly``: open for verification only (SQLite mode=ro, no schema or journal changes) - works on a
        store the caller may read but not write, e.g. the operator inspecting the service's evidence store."""
        from aiqf.governance.ledger import LockedConnection, create_private, use_rollback_journal

        self.path = str(path)
        self.signer = signer
        self._lock = threading.RLock()
        if readonly:
            if not Path(self.path).exists():
                raise sqlite3.OperationalError(f"unable to open database file {self.path}")
            raw = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, check_same_thread=False, isolation_level=None)
            raw.row_factory = sqlite3.Row
            self.db = LockedConnection(raw, self._lock)
            return
        create_private(self.path)
        raw = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=30)
        raw.row_factory = sqlite3.Row
        if self.path != ":memory:":
            use_rollback_journal(raw)
        self.db = LockedConnection(raw, self._lock)
        self.db.executescript(SCHEMA)

    def issue(self, body: dict, sealed_input: object | None = None) -> dict:
        """Sign, chain and persist one receipt in its own transaction (used for refusals after a rollback)."""
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                out = self.append(self.db, "main", body, sealed_input)
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
        return out

    def append(self, conn: sqlite3.Connection, schema: str, body: dict, sealed_input: object | None = None,
               idempotency: tuple[str, str] | None = None) -> dict:
        """Append within the CALLER's transaction. ``schema`` is "main" for this store's own connection or the
        alias under which the store is ATTACHed to another connection (the execution gate's atomic unit).
        The chain_lock update takes the store's write lock before the chain head is read, so concurrent
        writers through different connections can never fork the chain."""
        schema = _schema(schema)  # identifiers cannot be bound as parameters: allow-list instead
        signer = self.signer.current()  # one key snapshot for this receipt (rotation-safe)
        body = dict(body)
        body.setdefault("receipt_id", f"rcpt-{uuid.uuid4().hex[:16]}")
        body.setdefault("ended_at", _now())
        body["signer_key_id"] = signer.key_id
        if sealed_input is not None:
            body["input_sha256"] = sha256(canonical(sealed_input))
        # bandit B608: identifier is an allow-listed alias (_schema); values are bound
        conn.execute(f"UPDATE {schema}.chain_lock SET n = n + 1 WHERE id = 1")  # nosec B608
        row = conn.execute(f"SELECT receipt_hash FROM {schema}.receipts ORDER BY seq DESC LIMIT 1").fetchone()  # nosec B608
        prev = row[0] if row else GENESIS
        body["prev_hash"] = prev
        h = sha256(prev.encode() + canonical(body))
        sig = signer.sign(bytes.fromhex(h))
        conn.execute(
            f"INSERT INTO {schema}.receipts (receipt_id, created_at, action, outcome, scenario, subject, body, prev_hash,"  # nosec B608
            " receipt_hash, signature, signer_key_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (body["receipt_id"], body["ended_at"], body["action"], body["outcome"], body.get("scenario"),
             body.get("subject"), canonical(body).decode(), prev, h, sig, signer.key_id))
        if sealed_input is not None:
            conn.execute(f"INSERT INTO {schema}.sealed_inputs VALUES (?,?,?)",  # nosec B608
                         (body["receipt_id"], body["input_sha256"], canonical(sealed_input).decode()))
        if idempotency is not None:
            conn.execute(f"INSERT INTO {schema}.idempotency VALUES (?,?,?,?,?)",  # nosec B608
                         (idempotency[0], idempotency[1], body.get("input_sha256", ""), body["receipt_id"], _now()))
        return body | {"receipt_hash": h, "signature": sig}

    @staticmethod
    def idempotent_lookup(conn: sqlite3.Connection, schema: str, key_id: str, idem_key: str) -> dict | None:
        schema = _schema(schema)
        row = conn.execute(f"SELECT input_sha256, receipt_id FROM {schema}.idempotency WHERE key_id=? AND idem_key=?",  # nosec B608
                           (key_id, idem_key)).fetchone()
        return None if row is None else {"input_sha256": row[0], "receipt_id": row[1]}

    def get(self, receipt_id: str) -> dict:
        row = self.db.execute("SELECT * FROM receipts WHERE receipt_id=?", (receipt_id,)).fetchone()
        if row is None:
            raise KeyError(receipt_id)
        return json.loads(row["body"]) | {"receipt_hash": row["receipt_hash"], "signature": row["signature"]}

    def sealed_input(self, receipt_id: str):
        row = self.db.execute("SELECT * FROM sealed_inputs WHERE receipt_id=?", (receipt_id,)).fetchone()
        return None if row is None else {"sha256": row["input_sha256"], "input": json.loads(row["canonical_input"])}

    def list(self, limit: int = 100, outcome: str | None = None) -> list[dict]:
        sql = "SELECT body, receipt_hash FROM receipts" + (" WHERE outcome=?" if outcome else "")
        args = ((outcome,) if outcome else ()) + (limit,)
        rows = self.db.execute(sql + " ORDER BY seq DESC LIMIT ?", args).fetchall()
        return [json.loads(r["body"]) | {"receipt_hash": r["receipt_hash"]} for r in rows]

    def revocations(self) -> dict[str, str]:
        """receipt_id -> id of the released receipt.revoke receipt that withdrew it."""
        rows = self.db.execute("SELECT receipt_id, subject FROM receipts WHERE action='receipt.revoke' "
                               "AND outcome='released'").fetchall()
        return {r["subject"]: r["receipt_id"] for r in rows}

    def verify_chain(self, trust) -> dict:
        """Recompute every hash, check every link, every signature, and that the signing key was valid at the
        signing time (keyring: rotation and compromise). ``trust`` is a Keyring or a single public key."""
        from aiqf.control.keyring import Keyring

        ring = trust if isinstance(trust, Keyring) else Keyring.single(trust)
        prev, n, last_t, keys = GENESIS, 0, "", {}
        for r in self.db.execute("SELECT * FROM receipts ORDER BY seq"):
            body = json.loads(r["body"])
            h = sha256(r["prev_hash"].encode() + canonical(body))
            problems = []
            if r["prev_hash"] != prev or body.get("prev_hash") != prev:
                problems.append("chain link broken")
            if h != r["receipt_hash"]:
                problems.append("receipt content altered")
            if body.get("signer_key_id") != r["signer_key_id"]:
                problems.append("signer key id mismatch")
            k = ring.keys.get(r["signer_key_id"])
            if k is None or not verify(k.public, bytes.fromhex(r["receipt_hash"]), r["signature"]):
                problems.append("signature invalid")
            ok, why = ring.check(r["signer_key_id"], body.get("ended_at"))
            if not ok:
                problems.append(why)
            if body.get("ended_at", "") < last_t:
                problems.append("signing time goes backwards along the chain (back-dated receipt)")
            if problems:
                return {"valid": False, "receipts": n, "broken_at": r["receipt_id"], "problems": problems}
            prev, n, last_t = r["receipt_hash"], n + 1, body.get("ended_at", "")
            keys[r["signer_key_id"]] = keys.get(r["signer_key_id"], 0) + 1
        return {"valid": True, "receipts": n, "head_hash": prev, "signed_by": keys,
                "revoked_receipts": self.revocations()}

    def export(self, out: str | Path, keyring_doc: dict) -> dict:
        """Write a self-contained evidence bundle that `scripts/verify_receipts.py` checks without this codebase."""
        out = Path(out)
        out.mkdir(parents=True, exist_ok=True)
        rows = self.db.execute("SELECT * FROM receipts ORDER BY seq").fetchall()
        lines = [canonical({"seq": r["seq"], "receipt_id": r["receipt_id"], "body": json.loads(r["body"]),
                            "prev_hash": r["prev_hash"], "receipt_hash": r["receipt_hash"],
                            "signature": r["signature"], "signer_key_id": r["signer_key_id"]}).decode() for r in rows]
        sealed = [canonical({"receipt_id": r["receipt_id"], "input_sha256": r["input_sha256"],
                             "input": json.loads(r["canonical_input"])}).decode()
                  for r in self.db.execute("SELECT * FROM sealed_inputs ORDER BY receipt_id")]
        files = {"receipts.jsonl": "\n".join(lines) + "\n", "sealed_inputs.jsonl": "\n".join(sealed) + "\n",
                 "keyring.json": json.dumps(keyring_doc, indent=2)}
        for name, text in files.items():
            (out / name).write_text(text)
        manifest = {"format": "aiqf-evidence-bundle/1", "canonical_form": "AIQF-C14N-1", "created_at": _now(),
                    "receipts": len(rows), "head_hash": rows[-1]["receipt_hash"] if rows else GENESIS,
                    "files": {n: sha256(t.encode()) for n, t in files.items()}}
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
        return manifest

