"""Module 3: Data access layer (SQLite). All SQL lives here."""
import hashlib
import hmac
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

from . import audit

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY, role TEXT NOT NULL,
    salt BLOB NOT NULL, pw_hash BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS personnel (
    employee_id TEXT PRIMARY KEY, full_name TEXT NOT NULL, department TEXT NOT NULL,
    role TEXT NOT NULL, contract_type TEXT NOT NULL, salary REAL NOT NULL,
    record_hash TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    employee_id TEXT NOT NULL, record_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL);
"""
PBKDF2_ITERATIONS = 600_000  # OWASP Password Storage Cheat Sheet value for PBKDF2-HMAC-SHA256


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)


class Database:
    def __init__(self, path: str):
        if os.path.dirname(path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
        self.path = path
        self._write_lock = threading.Lock()
        with self._conn() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(SCHEMA)

    @contextmanager
    def _conn(self):
        """Open a connection, commit on success, roll back on error, always close."""
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    # ---- users -------------------------------------------------------
    def add_user(self, username: str, password: str, role: str) -> None:
        salt = os.urandom(16)
        with self._conn() as c:
            c.execute("INSERT OR REPLACE INTO users VALUES (?,?,?,?)",
                      (username, role, salt, hash_password(password, salt)))

    def check_password(self, username: str, password: str) -> str | None:
        """Return the user's role if the password is correct, otherwise None."""
        with self._conn() as c:
            row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        salt = row["salt"] if row else b"\0" * 16     # same work for unknown users
        candidate = hash_password(password, salt)
        if row and hmac.compare_digest(candidate, row["pw_hash"]):
            return row["role"]
        return None

    # ---- personnel + audit (one transaction per change) -----------------
    def list_personnel(self) -> list[dict]:
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM personnel ORDER BY employee_id")]

    def get_personnel(self, employee_id: str) -> dict | None:
        with self._conn() as c:
            r = c.execute("SELECT * FROM personnel WHERE employee_id=?", (employee_id,)).fetchone()
        return dict(r) if r else None

    def salaries_in(self, department: str) -> list[float]:
        with self._conn() as c:
            return [r[0] for r in c.execute(
                "SELECT salary FROM personnel WHERE department=?", (department,))]

    def save_personnel(self, rec: dict, actor: str, action: str) -> dict:
        rhash = audit.record_hash(rec)
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        with self._write_lock, self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("INSERT OR REPLACE INTO personnel VALUES (?,?,?,?,?,?,?,?)",
                      (rec["employee_id"], rec["full_name"], rec["department"], rec["role"],
                       rec["contract_type"], rec["salary"], rhash, ts))
            last = c.execute("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (last["seq"] + 1, last["entry_hash"]) if last else (1, audit.GENESIS_HASH)
            body = {"seq": seq, "ts": ts, "actor": actor, "action": action,
                    "employee_id": rec["employee_id"], "record_hash": rhash}
            entry_hash = audit.chain_hash(prev, body)
            c.execute("INSERT INTO audit_log VALUES (?,?,?,?,?,?,?,?)",
                      (seq, ts, actor, action, rec["employee_id"], rhash, prev, entry_hash))
        return {**rec, "record_hash": rhash, "audit_seq": seq}

    def audit_entries(self, limit: int | None = None) -> list[dict]:
        sql = "SELECT * FROM audit_log ORDER BY seq"
        if limit:
            sql = f"SELECT * FROM (SELECT * FROM audit_log ORDER BY seq DESC LIMIT {int(limit)}) ORDER BY seq"
        with self._conn() as c:
            return [dict(r) for r in c.execute(sql)]

    def verify_integrity(self) -> dict:
        entries = self.audit_entries()
        latest = {}
        for e in entries:
            latest[e["employee_id"]] = e["record_hash"]
        records = self.list_personnel()
        tampered = [r["employee_id"] for r in records
                    if audit.record_hash(r) != latest.get(r["employee_id"])]
        # D2: a record that the audit log knows about but the table no longer holds
        present = {r["employee_id"] for r in records}
        missing = sorted(eid for eid in latest if eid not in present)
        broken = audit.verify_chain(entries)
        return {"records_checked": len(records), "audit_entries_checked": len(entries),
                "tampered_records": tampered, "missing_records": missing,
                "broken_chain_links": broken,
                "status": "PASS" if not (tampered or missing or broken) else "FAIL"}
