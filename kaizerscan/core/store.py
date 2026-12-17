"""SQLite persistence for runs, transactions, assets, tech and findings.

One connection guarded by a lock: scans are I/O bound on the network, and a
single writer keeps the evidence chain ordered.  WAL keeps the GUI reads cheap.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any, Iterable

from .. import util

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, target TEXT, profile TEXT, started REAL, finished REAL,
    status TEXT, stats TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, check_id TEXT, title TEXT,
    severity TEXT, category TEXT, url TEXT, method TEXT, param TEXT,
    confidence TEXT, description TEXT, evidence TEXT, request TEXT, response TEXT,
    remediation TEXT, refs TEXT, cwe TEXT, owasp TEXT, cvss REAL, poc TEXT,
    extra TEXT, created REAL, dedupe TEXT UNIQUE
);
CREATE TABLE IF NOT EXISTS txns (
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, ts REAL, method TEXT, url TEXT,
    status INTEGER, length INTEGER, elapsed_ms REAL, label TEXT, tag TEXT,
    req_headers TEXT, req_body TEXT, resp_headers TEXT, resp_body TEXT, error TEXT,
    redirects TEXT
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT, value TEXT,
    meta TEXT, first_seen REAL, UNIQUE(run_id, kind, value)
);
CREATE TABLE IF NOT EXISTS tech (
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, name TEXT, version TEXT,
    category TEXT, evidence TEXT, UNIQUE(run_id, name, version)
);
CREATE TABLE IF NOT EXISTS callbacks (
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, token TEXT, source TEXT,
    remote TEXT, path TEXT, headers TEXT, ts REAL
);
CREATE INDEX IF NOT EXISTS idx_find_run ON findings(run_id, severity);
CREATE INDEX IF NOT EXISTS idx_txn_run ON txns(run_id, id);
CREATE INDEX IF NOT EXISTS idx_asset_run ON assets(run_id, kind);
"""


class Store:
    def __init__(self, path: str | None = None, run_id: str | None = None):
        util.ensure_dirs()
        self.path = path or util.DB_PATH
        self.run_id = run_id or time.strftime("%Y%m%d-%H%M%S")
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.commit()

    # ------------------------------------------------------------------ #
    def start_run(self, target: str, profile: str) -> str:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO runs(id,target,profile,started,status,stats) VALUES(?,?,?,?,?,?)",
                (self.run_id, target, profile, time.time(), "running", "{}"),
            )
            self._conn.commit()
        return self.run_id

    def run_info(self) -> dict:
        with self._lock:
            row = self._conn.execute("SELECT * FROM runs WHERE id=?", (self.run_id,)).fetchone()
            if row is None:
                row = self._conn.execute("SELECT * FROM runs ORDER BY started DESC LIMIT 1").fetchone()
        return dict(row) if row else {}

    def runs(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM runs ORDER BY started DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def finish_run(self, status: str = "done", stats: dict | None = None) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE runs SET finished=?, status=?, stats=? WHERE id=?",
                (time.time(), status, json.dumps(stats or {}), self.run_id),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    # ------------------------------------------------------------------ #
    def add_finding(self, f: Any) -> bool:
        # Deduplicate inside a run, never across runs: a re-scan of the same
        # target must record its own evidence instead of silently vanishing
        # behind a global UNIQUE constraint.
        dedupe = util.stable_hash(
            f"{self.run_id}|{f.check_id}|{f.url}|{f.param}|{f.title}")
        row = (
            self.run_id, f.check_id, f.title, f.severity, f.category, f.url, f.method,
            f.param, f.confidence, f.description, f.evidence, f.request, f.response,
            f.remediation, json.dumps(f.references), f.cwe, f.owasp, f.cvss,
            f.poc, json.dumps(f.extra), time.time(), dedupe,
        )
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO findings(run_id,check_id,title,severity,category,url,method,"
                    "param,confidence,description,evidence,request,response,remediation,refs,"
                    "cwe,owasp,cvss,poc,extra,created,dedupe) VALUES("
                    + ",".join("?" * 22) + ")",
                    row,
                )
                self._conn.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def add_txn(self, t: Any) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO txns(run_id,ts,method,url,status,length,elapsed_ms,label,tag,"
                "req_headers,req_body,resp_headers,resp_body,error,redirects) VALUES("
                + ",".join("?" * 15) + ")",
                (
                    self.run_id, t.ts, t.method, t.url, t.status, t.length, t.elapsed_ms,
                    t.label, t.tag, json.dumps(t.req_headers), t.req_body,
                    json.dumps(t.resp_headers), t.resp_body, t.error, json.dumps(t.redirects),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def add_asset(self, kind: str, value: str, meta: dict | None = None) -> None:
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT OR IGNORE INTO assets(run_id,kind,value,meta,first_seen) VALUES(?,?,?,?,?)",
                    (self.run_id, kind, value, json.dumps(meta or {}), time.time()),
                )
                self._conn.commit()
            except sqlite3.Error:
                pass

    def add_tech(self, name: str, version: str, category: str, evidence: str) -> None:
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT OR IGNORE INTO tech(run_id,name,version,category,evidence) VALUES(?,?,?,?,?)",
                    (self.run_id, name, version or "", category, evidence),
                )
                self._conn.commit()
            except sqlite3.Error:
                pass

    def add_callback(self, token: str, source: str, remote: str, path: str, headers: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO callbacks(run_id,token,source,remote,path,headers,ts) VALUES(?,?,?,?,?,?,?)",
                (self.run_id, token, source, remote, path, json.dumps(headers), time.time()),
            )
            self._conn.commit()

    # ------------------------------------------------------------------ #
    def findings(self, severity: str | None = None) -> list[dict]:
        sql = "SELECT * FROM findings WHERE run_id=?"
        args: list[Any] = [self.run_id]
        if severity:
            sql += " AND severity=?"
            args.append(severity)
        sql += " ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, id"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [self._rowdict(r) for r in rows]

    def finding(self, fid: int) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        return self._rowdict(row) if row else None

    def txns(self, limit: int = 500, offset: int = 0) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id,ts,method,url,status,length,elapsed_ms,label,tag,error "
                "FROM txns WHERE run_id=? ORDER BY id DESC LIMIT ? OFFSET ?",
                (self.run_id, limit, offset),
            ).fetchall()
        return [dict(r) for r in rows]

    def txn(self, tid: int) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM txns WHERE id=?", (tid,)).fetchone()
        if not row:
            return None
        data = dict(row)
        for key in ("req_headers", "resp_headers", "redirects"):
            try:
                data[key] = json.loads(data.get(key) or "{}")
            except Exception:
                pass
        return data

    def assets(self, kind: str | None = None) -> list[dict]:
        sql = "SELECT * FROM assets WHERE run_id=?"
        args: list[Any] = [self.run_id]
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        sql += " ORDER BY id"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [self._rowdict(r) for r in rows]

    def tech(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM tech WHERE run_id=? ORDER BY category,name", (self.run_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in util.SEVERITIES}
        with self._lock:
            rows = self._conn.execute(
                "SELECT severity, COUNT(*) n FROM findings WHERE run_id=? GROUP BY severity",
                (self.run_id,),
            ).fetchall()
        for row in rows:
            out[row["severity"]] = row["n"]
        out["total"] = sum(out.values())
        return out

    @staticmethod
    def _rowdict(row: sqlite3.Row | None) -> dict:
        if row is None:
            return {}
        data = dict(row)
        for key in ("refs", "extra"):
            try:
                data[key] = json.loads(data.get(key) or ("[]" if key == "refs" else "{}"))
            except Exception:
                pass
        return data
