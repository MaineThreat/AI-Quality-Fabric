"""Append-only, hash-chained audit ledger + human approval queue (SQLite).

Every governed action (prediction, rejection by the input contract, approval request,
human decision, model release, quality run) is written as an event whose hash covers
the previous event's hash. Editing or deleting any historical row breaks the chain,
which :meth:`Ledger.verify` detects - this is the "audit traceability" evidence.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
  seq          INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id     TEXT NOT NULL UNIQUE,
  event_time   TEXT NOT NULL,
  actor        TEXT NOT NULL,
  role         TEXT NOT NULL,
  action       TEXT NOT NULL,
  scenario     TEXT,
  subject_id   TEXT,
  payload      TEXT NOT NULL,
  prev_hash    TEXT NOT NULL,
  event_hash   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
  request_id    TEXT PRIMARY KEY,
  scenario      TEXT NOT NULL,
  entity_id     TEXT NOT NULL,
  model_version TEXT NOT NULL,
  score         REAL NOT NULL,
  requested_by  TEXT NOT NULL,
  requested_at  TEXT NOT NULL,
  status        TEXT NOT NULL DEFAULT 'pending',
  reviewer      TEXT,
  rationale     TEXT,
  decided_at    TEXT
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
"""


class GovernanceError(Exception):
    """Raised when a request violates a governance control (SoD, state, authorisation)."""


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _hash(prev: str, body: dict) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev + canonical).encode()).hexdigest()


class Ledger:
    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    # ---------------------------------------------------------------- audit
    def record(self, actor: str, role: str, action: str, scenario: str | None = None,
               subject_id: str | None = None, payload: dict | None = None) -> dict:
        with self._lock:
            row = self.db.execute("SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row["event_hash"] if row else GENESIS
            body = {"event_id": str(uuid.uuid4()), "event_time": _now(), "actor": actor, "role": role,
                    "action": action, "scenario": scenario, "subject_id": subject_id, "payload": payload or {}}
            h = _hash(prev, body)
            self.db.execute(
                "INSERT INTO audit_events (event_id, event_time, actor, role, action, scenario, subject_id,"
                " payload, prev_hash, event_hash) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (body["event_id"], body["event_time"], actor, role, action, scenario, subject_id,
                 json.dumps(body["payload"], sort_keys=True, default=str), prev, h))
            self.db.commit()
            return body | {"prev_hash": prev, "event_hash": h}

    def verify(self) -> dict:
        prev, n = GENESIS, 0
        for r in self.db.execute("SELECT * FROM audit_events ORDER BY seq"):
            body = {k: r[k] for k in ("event_id", "event_time", "actor", "role", "action", "scenario", "subject_id")}
            body["payload"] = json.loads(r["payload"])
            if r["prev_hash"] != prev or _hash(prev, body) != r["event_hash"]:
                return {"valid": False, "events": n, "broken_at_seq": r["seq"], "event_id": r["event_id"]}
            prev, n = r["event_hash"], n + 1
        return {"valid": True, "events": n, "head_hash": prev}

    def events(self, scenario: str | None = None, limit: int = 1000) -> pd.DataFrame:
        sql = "SELECT * FROM audit_events" + (" WHERE scenario = ?" if scenario else "") + " ORDER BY seq DESC LIMIT ?"
        args = (scenario, limit) if scenario else (limit,)
        return pd.read_sql_query(sql, self.db, params=args)

    # ---------------------------------------------------------------- approvals
    def request_approval(self, scenario: str, entity_id: str, model_version: str, score: float,
                         requested_by: str) -> str:
        rid = f"apr-{uuid.uuid4().hex[:12]}"
        with self._lock:
            self.db.execute(
                "INSERT INTO approvals (request_id, scenario, entity_id, model_version, score, requested_by,"
                " requested_at) VALUES (?,?,?,?,?,?,?)",
                (rid, scenario, entity_id, model_version, score, requested_by, _now()))
            self.db.commit()
        self.record(requested_by, "system", "approval.requested", scenario, rid,
                    {"entity_id": entity_id, "score": score, "model_version": model_version})
        return rid

    def decide(self, request_id: str, reviewer: str, decision: str, rationale: str) -> dict:
        if decision not in ("approved", "rejected"):
            raise GovernanceError("decision must be 'approved' or 'rejected'")
        if len(rationale.strip()) < 10:
            raise GovernanceError("a rationale of at least 10 characters is required for the audit record")
        row = self.db.execute("SELECT * FROM approvals WHERE request_id = ?", (request_id,)).fetchone()
        if row is None:
            raise KeyError(request_id)
        if row["status"] != "pending":
            raise GovernanceError(f"request already {row['status']}")
        if row["requested_by"] == reviewer:
            raise GovernanceError("segregation of duties: the requester cannot approve their own request")
        with self._lock:
            self.db.execute("UPDATE approvals SET status=?, reviewer=?, rationale=?, decided_at=? WHERE request_id=?",
                            (decision, reviewer, rationale, _now(), request_id))
            self.db.commit()
        self.record(reviewer, "reviewer", f"approval.{decision}", row["scenario"], request_id,
                    {"entity_id": row["entity_id"], "rationale": rationale})
        return self.approval(request_id)

    def approval(self, request_id: str) -> dict:
        row = self.db.execute("SELECT * FROM approvals WHERE request_id = ?", (request_id,)).fetchone()
        if row is None:
            raise KeyError(request_id)
        return dict(row)

    def approvals(self, status: str | None = None, scenario: str | None = None) -> list[dict]:
        sql, args = "SELECT * FROM approvals WHERE 1=1", []
        if status:
            sql, args = sql + " AND status = ?", [*args, status]
        if scenario:
            sql, args = sql + " AND scenario = ?", [*args, scenario]
        return [dict(r) for r in self.db.execute(sql + " ORDER BY requested_at DESC", args)]
