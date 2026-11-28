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
CREATE TRIGGER IF NOT EXISTS receipts_no_update BEFORE UPDATE ON receipts
BEGIN SELECT RAISE(ABORT, 'receipts are append-only'); END;
CREATE TRIGGER IF NOT EXISTS receipts_no_delete BEFORE DELETE ON receipts
BEGIN SELECT RAISE(ABORT, 'receipts are append-only'); END;
"""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


class ReceiptStore:
    def __init__(self, path: str | Path, signer: Signer):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.signer = signer
        self._lock = threading.Lock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=30)
        self.db.row_factory = sqlite3.Row
        if self.path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    def issue(self, body: dict, sealed_input: object | None = None) -> dict:
        """Sign, chain and persist one receipt (cross-process safe: SQLite BEGIN IMMEDIATE)."""
        body = dict(body)
        body.setdefault("receipt_id", f"rcpt-{uuid.uuid4().hex[:16]}")
        body.setdefault("ended_at", _now())
        body["signer_key_id"] = self.signer.key_id
        if sealed_input is not None:
            body["input_sha256"] = sha256(canonical(sealed_input))
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute("SELECT receipt_hash FROM receipts ORDER BY seq DESC LIMIT 1").fetchone()
                prev = row["receipt_hash"] if row else GENESIS
                body["prev_hash"] = prev
                h = sha256(prev.encode() + canonical(body))
                sig = self.signer.sign(bytes.fromhex(h))
                self.db.execute(
                    "INSERT INTO receipts (receipt_id, created_at, action, outcome, scenario, subject, body, prev_hash,"
                    " receipt_hash, signature, signer_key_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (body["receipt_id"], body["ended_at"], body["action"], body["outcome"], body.get("scenario"),
                     body.get("subject"), canonical(body).decode(), prev, h, sig, self.signer.key_id))
                if sealed_input is not None:
                    self.db.execute("INSERT INTO sealed_inputs VALUES (?,?,?)",
                                    (body["receipt_id"], body["input_sha256"], canonical(sealed_input).decode()))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
        return body | {"receipt_hash": h, "signature": sig}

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

    def verify_chain(self, public_key) -> dict:
        """Recompute every hash, check every link and every signature."""
        prev, n = GENESIS, 0
        for r in self.db.execute("SELECT * FROM receipts ORDER BY seq"):
            body = json.loads(r["body"])
            h = sha256(r["prev_hash"].encode() + canonical(body))
            problems = []
            if r["prev_hash"] != prev or body.get("prev_hash") != prev:
                problems.append("chain link broken")
            if h != r["receipt_hash"]:
                problems.append("receipt content altered")
            if not verify(public_key, bytes.fromhex(r["receipt_hash"]), r["signature"]):
                problems.append("signature invalid")
            if problems:
                return {"valid": False, "receipts": n, "broken_at": r["receipt_id"], "problems": problems}
            prev, n = r["receipt_hash"], n + 1
        return {"valid": True, "receipts": n, "head_hash": prev}
