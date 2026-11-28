"""Append-only, hash-chained audit ledger + human approval queue (SQLite).

Every governed action (prediction, rejection by the input contract, approval request,
human decision, model release, quality run) is written as an event whose hash covers
the previous event's hash. Editing or deleting any historical row breaks the chain,
which :meth:`Ledger.verify` detects - this is the "audit traceability" evidence.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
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


def use_rollback_journal(db: sqlite3.Connection, schema: str = "main") -> None:
    """Rollback-journal mode with synchronous=FULL. SQLite commits a transaction that spans ATTACHed database files
    atomically - including across a crash or power loss - via its super-journal, but ONLY when no file is in WAL
    or in-memory journal mode and syncs are not disabled. The execution gate relies on this to commit governance
    state and its decision receipt as one unit (https://www.sqlite.org/atomiccommit.html section 5)."""
    try:
        if db.execute(f"PRAGMA {schema}.journal_mode").fetchone()[0].lower() in ("wal", "memory", "off"):
            db.execute(f"PRAGMA {schema}.journal_mode=DELETE")
    except sqlite3.OperationalError:
        pass  # another connection holds the file; the first opener converts it
    db.execute(f"PRAGMA {schema}.synchronous=FULL")


def create_private(path: str | Path) -> None:
    """Evidence stores are created without world access (they hold sealed inputs)."""
    p = Path(path)
    if str(path) != ":memory:" and not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.touch(mode=0o640)
        os.chmod(p, 0o640)


class _Result:
    """A fully materialised statement result (fetched while the connection lock was held)."""

    __slots__ = ("_rows", "rowcount", "lastrowid", "description")

    def __init__(self, cur: sqlite3.Cursor):
        self._rows = cur.fetchall()
        self.rowcount, self.lastrowid, self.description = cur.rowcount, cur.lastrowid, cur.description

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)

    def __iter__(self):
        return iter(self._rows)


class LockedConnection:
    """One SQLite connection shared by a thread pool. Every statement executes AND is fetched under the owner's
    re-entrant lock, and an open transaction holds that lock until COMMIT/ROLLBACK - so a concurrent request can
    neither interleave statements with it nor read its uncommitted writes."""

    def __init__(self, conn: sqlite3.Connection, lock):
        self.raw, self._lock = conn, lock

    def execute(self, sql: str, args=()) -> _Result:
        with self._lock:
            return _Result(self.raw.execute(sql, args))

    def executescript(self, script: str) -> None:
        with self._lock:
            self.raw.executescript(script)

    def __getattr__(self, name):  # in_transaction, row_factory, backup, close, ...
        return getattr(self.raw, name)


class Ledger:
    """Writers are serialised across threads (a lock) AND processes (SQLite ``BEGIN IMMEDIATE``), so the API,
    the pipeline and Airflow can share one database without forking the hash chain."""

    def __init__(self, path: str | Path = ":memory:", readonly: bool = False):
        self.path = str(path)
        self._lock = threading.RLock()
        self._depth = 0
        if readonly:  # verification only: no schema, journal or permission changes; works on a read-only file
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
        self._depth = 0

    def attach(self, path: str | Path, alias: str) -> None:
        """Attach another database (e.g. the receipt store) so one transaction can span both files."""
        attached = {r[1] for r in self.db.execute("PRAGMA database_list")}
        if alias not in attached:
            self.db.execute(f"ATTACH DATABASE ? AS {alias}", (str(path),))
            with self._lock:
                use_rollback_journal(self.db.raw, alias)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """One atomic unit of work holding the database write lock (re-entrant within a thread)."""
        with self._lock:
            outer = self._depth == 0
            if outer:
                self.db.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield self.db
            except BaseException:
                self._depth -= 1
                if outer:
                    self.db.execute("ROLLBACK")
                raise
            self._depth -= 1
            if outer:
                try:
                    self.db.execute("COMMIT")
                except BaseException:
                    if self.db.in_transaction:
                        self.db.execute("ROLLBACK")
                    raise

    def snapshot(self, target: str | Path) -> Path:
        """Consistent copy of the whole database via SQLite's backup API."""
        target = Path(target)
        create_private(target)
        dst = sqlite3.connect(target)
        with self._lock:
            self.db.raw.backup(dst)
        dst.close()
        return target

    def close(self) -> None:
        """Close the connection (rollback-journal mode: the main file is always self-contained)."""
        with self._lock:
            self.db.close()

    # ---------------------------------------------------------------- audit
    def record(self, actor: str, role: str, action: str, scenario: str | None = None,
               subject_id: str | None = None, payload: dict | None = None) -> dict:
        with self.transaction():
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
        with self._lock:
            return pd.read_sql_query(sql, self.db.raw, params=args)

    # ---------------------------------------------------------------- approvals
    def request_approval(self, scenario: str, entity_id: str, model_version: str, score: float,
                         requested_by: str, role: str = "service") -> str:
        rid = f"apr-{uuid.uuid4().hex[:12]}"
        with self.transaction():
            self.db.execute(
                "INSERT INTO approvals (request_id, scenario, entity_id, model_version, score, requested_by,"
                " requested_at) VALUES (?,?,?,?,?,?,?)",
                (rid, scenario, entity_id, model_version, score, requested_by, _now()))
            self.record(requested_by, role, "approval.requested", scenario, rid,
                        {"entity_id": entity_id, "score": score, "model_version": model_version})
        return rid

    def decide(self, request_id: str, reviewer: str, decision: str, rationale: str, role: str = "reviewer") -> dict:
        if decision not in ("approved", "rejected"):
            raise GovernanceError("decision must be 'approved' or 'rejected'")
        if len(rationale.strip()) < 10:
            raise GovernanceError("a rationale of at least 10 characters is required for the audit record")
        # Read, check and write in one locked transaction; the conditional UPDATE makes a concurrent second
        # decision on the same request impossible even if two callers passed the checks at the same time.
        with self.transaction():
            row = self.db.execute("SELECT * FROM approvals WHERE request_id = ?", (request_id,)).fetchone()
            if row is None:
                raise KeyError(request_id)
            if row["status"] != "pending":
                raise GovernanceError(f"request already {row['status']}")
            if row["requested_by"] == reviewer:
                raise GovernanceError("segregation of duties: the requester cannot approve their own request")
            cur = self.db.execute(
                "UPDATE approvals SET status=?, reviewer=?, rationale=?, decided_at=? "
                "WHERE request_id=? AND status='pending'",
                (decision, reviewer, rationale, _now(), request_id))
            if cur.rowcount != 1:
                raise GovernanceError("request was decided concurrently")
            self.record(reviewer, role, f"approval.{decision}", row["scenario"], request_id,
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
