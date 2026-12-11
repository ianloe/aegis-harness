"""Local SQLite state store for tasks, sessions, approvals, and telemetry queue."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    risk_tier TEXT NOT NULL,
    branch TEXT NOT NULL,
    requester TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    active_model TEXT,
    task_spend_usd REAL NOT NULL DEFAULT 0.0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    model TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    started_at TEXT NOT NULL,
    ended_at TEXT
);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    requester TEXT NOT NULL,
    approver TEXT NOT NULL,
    risk_tier TEXT NOT NULL,
    decision TEXT NOT NULL,
    notes TEXT,
    diff_hash TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS telemetry_queue (
    event_id TEXT PRIMARY KEY,
    endpoint TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at TEXT NOT NULL,
    delivered_at TEXT
);

CREATE TABLE IF NOT EXISTS checkpoints (
    date_utc TEXT PRIMARY KEY,
    entries_count INTEGER NOT NULL,
    head_hash TEXT NOT NULL,
    signature TEXT NOT NULL,
    sent_to_aegis INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kill_switches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reason TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    halted_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS login_attempts (
    ip TEXT PRIMARY KEY,
    attempts_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS active_processes (
    session_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    pid INTEGER,
    container_name TEXT,
    started_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    token_id TEXT PRIMARY KEY,
    revoked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS loop_runs (
    loop_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    goal TEXT NOT NULL,
    status TEXT NOT NULL,
    iteration INTEGER NOT NULL DEFAULT 0,
    max_iterations INTEGER NOT NULL,
    last_diff_hash TEXT,
    reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS graph_runs (
    run_id TEXT PRIMARY KEY,
    graph_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    status TEXT NOT NULL,
    current_node TEXT NOT NULL,
    steps_executed INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS task_specs (
    task_id TEXT NOT NULL,
    feature TEXT NOT NULL,
    added_at TEXT NOT NULL,
    PRIMARY KEY (task_id, feature)
);
"""


class StateStore:
    """Thin SQLite wrapper for local Harness operational state."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)
            task_cols = {r["name"] for r in conn.execute("PRAGMA table_info(tasks)").fetchall()}
            if "task_spend_usd" not in task_cols:
                conn.execute("ALTER TABLE tasks ADD COLUMN task_spend_usd REAL NOT NULL DEFAULT 0.0")
            app_cols = {r["name"] for r in conn.execute("PRAGMA table_info(approvals)").fetchall()}
            if "diff_hash" not in app_cols:
                conn.execute("ALTER TABLE approvals ADD COLUMN diff_hash TEXT")

    def create_task(
        self,
        *,
        task_id: str,
        title: str,
        risk_tier: str,
        branch: str,
        requester: str,
        active_model: Optional[str],
        now_iso: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tasks (task_id, title, risk_tier, branch, requester, status, active_model, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)
                """,
                (task_id, title, risk_tier, branch, requester, active_model, now_iso, now_iso),
            )

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            return dict(row) if row else None

    def list_tasks(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM tasks ORDER BY created_at DESC").fetchall()
            return [dict(r) for r in rows]

    def list_sessions(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM sessions ORDER BY started_at DESC").fetchall()
            return [dict(r) for r in rows]

    def set_active_model(self, task_id: str, model: str, now_iso: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE tasks SET active_model = ?, updated_at = ? WHERE task_id = ?",
                (model, now_iso, task_id),
            )

    def create_session(
        self,
        *,
        session_id: str,
        task_id: str,
        actor: str,
        model: Optional[str],
        now_iso: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sessions (session_id, task_id, actor, model, status, started_at)
                VALUES (?, ?, ?, ?, 'active', ?)
                """,
                (session_id, task_id, actor, model, now_iso),
            )

    def halt_all_sessions(self, now_iso: str, reason: str = "Operator kill switch") -> int:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE sessions SET status = 'killed', ended_at = ? WHERE status = 'active'",
                (now_iso,),
            )
            conn.execute(
                "UPDATE tasks SET status = 'halted', updated_at = ? WHERE status = 'active'",
                (now_iso,),
            )
            conn.execute(
                "INSERT INTO kill_switches (reason, active, halted_at) VALUES (?, 1, ?)",
                (reason, now_iso),
            )
            return cur.rowcount

    def is_halted(self, task_id: Optional[str] = None) -> bool:
        with self._connect() as conn:
            ks = conn.execute("SELECT 1 FROM kill_switches WHERE active = 1 LIMIT 1").fetchone()
            if ks is not None:
                return True
            if task_id:
                row = conn.execute("SELECT status FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
                if row and row["status"] == "halted":
                    return True
            return False

    def clear_killswitch(self) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE kill_switches SET active = 0 WHERE active = 1")

    def get_task_spend(self, task_id: str) -> float:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT task_spend_usd FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            return float(row["task_spend_usd"]) if row else 0.0

    def add_task_spend(self, task_id: str, amount_usd: float, now_iso: str) -> float:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE tasks
                SET task_spend_usd = task_spend_usd + ?, updated_at = ?
                WHERE task_id = ?
                """,
                (amount_usd, now_iso, task_id),
            )
            row = conn.execute(
                "SELECT task_spend_usd FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            return float(row["task_spend_usd"]) if row else amount_usd

    def record_checkpoint(
        self,
        *,
        date_utc: str,
        entries_count: int,
        head_hash: str,
        signature: str,
        created_at: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO checkpoints (date_utc, entries_count, head_hash, signature, sent_to_aegis, created_at)
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (date_utc, entries_count, head_hash, signature, created_at),
            )

    def record_approval(
        self,
        *,
        task_id: str,
        requester: str,
        approver: str,
        risk_tier: str,
        decision: str,
        notes: Optional[str],
        now_iso: str,
        diff_hash: Optional[str] = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO approvals (task_id, requester, approver, risk_tier, decision, notes, diff_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (task_id, requester, approver, risk_tier, decision, notes, diff_hash, now_iso),
            )

    def register_process(
        self,
        *,
        session_id: str,
        task_id: str,
        pid: Optional[int],
        container_name: Optional[str],
        started_at: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO active_processes (session_id, task_id, pid, container_name, started_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (session_id, task_id, pid, container_name, started_at),
            )

    def unregister_process(self, session_id: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM active_processes WHERE session_id = ?", (session_id,))

    def list_active_processes(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM active_processes").fetchall()
            return [dict(r) for r in rows]

    def revoke_token(self, token_id: str, now_iso: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO revoked_tokens (token_id, revoked_at) VALUES (?, ?)",
                (token_id, now_iso),
            )

    def is_token_revoked(self, token_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM revoked_tokens WHERE token_id = ?", (token_id,)).fetchone()
            return row is not None

    def get_failed_logins(self, ip: str, now_ts: float, window_seconds: float = 60.0) -> List[float]:
        import json

        with self._connect() as conn:
            row = conn.execute("SELECT attempts_json FROM login_attempts WHERE ip = ?", (ip,)).fetchone()
            if not row:
                return []
            attempts = [float(t) for t in json.loads(row["attempts_json"]) if now_ts - float(t) < window_seconds]
            return attempts

    def record_failed_login(self, ip: str, now_ts: float, window_seconds: float = 60.0) -> List[float]:
        import json

        attempts = self.get_failed_logins(ip, now_ts, window_seconds)
        attempts.append(now_ts)
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO login_attempts (ip, attempts_json) VALUES (?, ?)",
                (ip, json.dumps(attempts)),
            )
        return attempts

    def clear_failed_logins(self, ip: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM login_attempts WHERE ip = ?", (ip,))

    def list_approvals(self, task_id: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM approvals WHERE task_id = ? ORDER BY created_at ASC",
                (task_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def enqueue_telemetry(
        self,
        *,
        event_id: str,
        endpoint: str,
        payload_json: str,
        created_at: str,
    ) -> bool:
        """Insert a telemetry item idempotently. Returns False if event_id already exists."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO telemetry_queue (event_id, endpoint, payload_json, status, attempts, created_at)
                VALUES (?, ?, ?, 'pending', 0, ?)
                """,
                (event_id, endpoint, payload_json, created_at),
            )
            return cur.rowcount > 0

    def pending_telemetry(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM telemetry_queue
                WHERE status = 'pending'
                ORDER BY attempts ASC, created_at ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_telemetry_delivered(self, event_id: str, delivered_at: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE telemetry_queue
                SET status = 'delivered', attempts = attempts + 1, delivered_at = ?, last_error = NULL
                WHERE event_id = ?
                """,
                (delivered_at, event_id),
            )

    def mark_telemetry_failed(self, event_id: str, error: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE telemetry_queue
                SET attempts = attempts + 1, last_error = ?
                WHERE event_id = ?
                """,
                (error[:500], event_id),
            )

    def telemetry_queue_counts(self) -> Dict[str, int]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM telemetry_queue GROUP BY status"
            ).fetchall()
            return {r["status"]: int(r["cnt"]) for r in rows}

    def create_loop_run(
        self,
        *,
        loop_id: str,
        task_id: str,
        goal: str,
        max_iterations: int,
        now_iso: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO loop_runs (loop_id, task_id, goal, status, iteration, max_iterations, created_at, updated_at)
                VALUES (?, ?, ?, 'running', 0, ?, ?, ?)
                """,
                (loop_id, task_id, goal, max_iterations, now_iso, now_iso),
            )

    def update_loop_run(
        self,
        *,
        loop_id: str,
        status: str,
        iteration: int,
        last_diff_hash: Optional[str],
        reason: Optional[str],
        now_iso: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE loop_runs
                SET status = ?, iteration = ?, last_diff_hash = ?, reason = ?, updated_at = ?
                WHERE loop_id = ?
                """,
                (status, iteration, last_diff_hash, reason, now_iso, loop_id),
            )

    def get_loop_run(self, loop_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM loop_runs WHERE loop_id = ?", (loop_id,)).fetchone()
            return dict(row) if row else None

    def create_graph_run(
        self,
        *,
        run_id: str,
        graph_id: str,
        task_id: str,
        current_node: str,
        now_iso: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO graph_runs (run_id, graph_id, task_id, status, current_node, steps_executed, created_at, updated_at)
                VALUES (?, ?, ?, 'running', ?, 0, ?, ?)
                """,
                (run_id, graph_id, task_id, current_node, now_iso, now_iso),
            )

    def update_graph_run(
        self,
        *,
        run_id: str,
        status: str,
        current_node: str,
        steps_executed: int,
        reason: Optional[str],
        now_iso: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE graph_runs
                SET status = ?, current_node = ?, steps_executed = ?, reason = ?, updated_at = ?
                WHERE run_id = ?
                """,
                (status, current_node, steps_executed, reason, now_iso, run_id),
            )

    def get_graph_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM graph_runs WHERE run_id = ?", (run_id,)).fetchone()
            return dict(row) if row else None

    def add_task_spec(self, task_id: str, feature: str, now_iso: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO task_specs (task_id, feature, added_at) VALUES (?, ?, ?)",
                (task_id, feature, now_iso),
            )

    def remove_task_spec(self, task_id: str, feature: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM task_specs WHERE task_id = ? AND feature = ?",
                (task_id, feature),
            )

    def remove_feature_from_all_tasks(self, feature: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM task_specs WHERE feature = ?", (feature,))

    def list_task_specs(self, task_id: str) -> List[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT feature FROM task_specs WHERE task_id = ? ORDER BY added_at ASC, feature ASC",
                (task_id,),
            ).fetchall()
            return [str(r["feature"]) for r in rows]
