"""SQLite persistence layer for events, alerts, IP blocklist, and threat reports."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import settings
from app.utils.security import safe_json_loads, utc_now_iso

_EVENT_MIGRATION_COLUMNS: dict[str, str] = {
    "tactic": "TEXT DEFAULT ''",
    "sensor_name": "TEXT DEFAULT 'api-ingest'",
    "destination_port": "INTEGER DEFAULT 0",
    "username": "TEXT DEFAULT ''",
    "password": "TEXT DEFAULT ''",
    "session_id": "TEXT DEFAULT ''",
    "anomaly_score": "REAL DEFAULT 0",
    "raw_payload": "TEXT DEFAULT ''",
    "recommended_actions": "TEXT DEFAULT '[]'",
    "llm_analysis": "TEXT DEFAULT '{}'",
    "ml_breakdown": "TEXT DEFAULT '{}'",
}

_ATTACK_TACTIC_DEFAULTS: dict[str, str] = {
    "brute_force": "Credential Access",
    "port_scan": "Reconnaissance",
    "malware_drop": "Execution",
    "command_injection": "Execution",
    "suspicious_activity": "Discovery",
}


def get_db_path() -> Path:
    return settings.db_path


@contextmanager
def connect(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    target = db_path or get_db_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(target, timeout=10.0)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL;")
    con.execute("PRAGMA foreign_keys=ON;")
    con.execute("PRAGMA busy_timeout=5000;")
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def init_db(db_path: Path | None = None) -> None:
    """Create tables if needed, migrate legacy schema, and backfill alerts."""
    with connect(db_path) as con:
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source_ip TEXT,
                protocol TEXT,
                event_type TEXT,
                failed_logins INTEGER,
                unique_ports INTEGER,
                shell_command TEXT,
                payload_url TEXT,
                attack_type TEXT,
                confidence REAL,
                risk_score INTEGER,
                severity TEXT,
                mitre_technique TEXT,
                iocs TEXT,
                summary TEXT
            )
            """
        )

        existing_cols = {
            row["name"]
            for row in con.execute("PRAGMA table_info(events)").fetchall()
        }
        for col_name, col_def in _EVENT_MIGRATION_COLUMNS.items():
            if col_name not in existing_cols:
                con.execute(f"ALTER TABLE events ADD COLUMN {col_name} {col_def}")

        con.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_events_ip ON events(source_ip)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_events_sev ON events(severity)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_events_payload ON events(payload_url)")

        con.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER UNIQUE NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                assigned_to TEXT DEFAULT 'unassigned',
                notes TEXT DEFAULT '',
                analyst_verdict TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE
            )
            """
        )
        con.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity)")

        con.execute(
            """
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT UNIQUE NOT NULL,
                reason TEXT NOT NULL,
                risk_score INTEGER DEFAULT 80,
                blocked_by TEXT DEFAULT 'soc-analyst',
                blocked_at TEXT NOT NULL,
                expires_at TEXT DEFAULT '',
                active INTEGER NOT NULL DEFAULT 1
            )
            """
        )

        con.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER UNIQUE NOT NULL,
                title TEXT NOT NULL,
                executive_summary TEXT NOT NULL,
                attack_narrative TEXT NOT NULL,
                mitre_json TEXT NOT NULL DEFAULT '{}',
                iocs_json TEXT NOT NULL DEFAULT '{}',
                containment_json TEXT NOT NULL DEFAULT '[]',
                llm_provider TEXT DEFAULT 'deterministic-soc-engine',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE
            )
            """
        )

        # Backfill missing tactics and alerts for legacy rows
        legacy_events = con.execute(
            """
            SELECT e.*
            FROM events e
            LEFT JOIN alerts a ON a.event_id = e.id
            WHERE a.id IS NULL OR e.tactic IS NULL OR e.tactic = ''
            """
        ).fetchall()

        now_iso = utc_now_iso()
        for row in legacy_events:
            tactic = row["tactic"] or _ATTACK_TACTIC_DEFAULTS.get(
                row["attack_type"], "Discovery"
            )
            recommended = safe_json_loads(row["recommended_actions"], None)
            if not recommended:
                recommended = [
                    "Inspect correlated sessions from source IP.",
                    "Preserve raw honeypot telemetry logs for forensic chain.",
                    "Harden exposed IoT protocols and rotate default credentials.",
                ]
            con.execute(
                """
                UPDATE events
                SET tactic = ?,
                    recommended_actions = CASE
                        WHEN recommended_actions IS NULL OR recommended_actions = '[]' OR recommended_actions = ''
                        THEN ?
                        ELSE recommended_actions
                    END
                WHERE id = ?
                """,
                (tactic, json.dumps(recommended), row["id"]),
            )

            existing_alert = con.execute(
                "SELECT id FROM alerts WHERE event_id = ?", (row["id"],)
            ).fetchone()
            if existing_alert is None:
                title = (
                    f"{(row['attack_type'] or 'threat').replace('_', ' ').title()} "
                    f"from {row['source_ip']}"
                )
                created = row["timestamp"] or now_iso
                con.execute(
                    """
                    INSERT INTO alerts (
                        event_id, title, severity, status, assigned_to,
                        notes, analyst_verdict, created_at, updated_at
                    )
                    VALUES (?, ?, ?, 'open', 'unassigned', '', '', ?, ?)
                    """,
                    (
                        row["id"],
                        title,
                        row["severity"] or "medium",
                        created,
                        now_iso,
                    ),
                )


def _deserialize_event(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    d = dict(row)
    d["iocs"] = safe_json_loads(d.get("iocs"), {})
    d["recommended_actions"] = safe_json_loads(d.get("recommended_actions"), [])
    d["llm_analysis"] = safe_json_loads(d.get("llm_analysis"), {})
    d["ml_breakdown"] = safe_json_loads(d.get("ml_breakdown"), {})
    return d


def get_recent_ip_history(source_ip: str, db_path: Path | None = None) -> dict[str, Any]:
    with connect(db_path) as con:
        row = con.execute(
            """
            SELECT COUNT(*) AS event_count,
                   COALESCE(MAX(risk_score), 0) AS max_risk,
                   COALESCE(AVG(risk_score), 0) AS avg_risk
            FROM events
            WHERE source_ip = ?
            """,
            (source_ip,),
        ).fetchone()
        blocked = con.execute(
            "SELECT active FROM blocked_ips WHERE ip = ? AND active = 1",
            (source_ip,),
        ).fetchone()
    return {
        "event_count": int(row["event_count"]) if row else 0,
        "max_risk": int(row["max_risk"]) if row else 0,
        "avg_risk": round(float(row["avg_risk"]), 1) if row else 0.0,
        "is_blocked": bool(blocked),
    }


def insert_event_and_alert(
    *,
    timestamp: str,
    source_ip: str,
    protocol: str,
    event_type: str,
    failed_logins: int,
    unique_ports: int,
    shell_command: str,
    payload_url: str,
    sensor_name: str,
    destination_port: int,
    username: str,
    raw_payload: str,
    attack_type: str,
    confidence: float,
    risk_score: int,
    severity: str,
    tactic: str,
    mitre_technique: str,
    iocs: dict[str, Any],
    summary: str,
    recommended_actions: list[str],
    llm_analysis: dict[str, Any],
    ml_breakdown: dict[str, Any],
    report_data: dict[str, Any] | None = None,
    password: str = "",
    session_id: str = "",
    anomaly_score: float = 0.0,
    db_path: Path | None = None,
) -> tuple[int, int]:
    now_iso = utc_now_iso()
    with connect(db_path) as con:
        cur = con.execute(
            """
            INSERT INTO events (
                timestamp, source_ip, protocol, event_type,
                failed_logins, unique_ports, shell_command, payload_url,
                attack_type, confidence, risk_score, severity,
                mitre_technique, iocs, summary,
                tactic, sensor_name, destination_port, username,
                raw_payload, recommended_actions, llm_analysis, ml_breakdown,
                password, session_id, anomaly_score
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                source_ip,
                protocol,
                event_type,
                failed_logins,
                unique_ports,
                shell_command,
                payload_url,
                attack_type,
                confidence,
                risk_score,
                severity,
                mitre_technique,
                json.dumps(iocs),
                summary,
                tactic,
                sensor_name,
                destination_port,
                username,
                raw_payload,
                json.dumps(recommended_actions),
                json.dumps(llm_analysis),
                json.dumps(ml_breakdown),
                password,
                session_id,
                float(anomaly_score),
            ),
        )
        event_id = int(cur.lastrowid)

        alert_title = f"{attack_type.replace('_', ' ').title()} detected from {source_ip}"
        alert_cur = con.execute(
            """
            INSERT INTO alerts (
                event_id, title, severity, status, assigned_to,
                notes, analyst_verdict, created_at, updated_at
            )
            VALUES (?, ?, ?, 'open', 'unassigned', '', '', ?, ?)
            """,
            (event_id, alert_title, severity, timestamp, now_iso),
        )
        alert_id = int(alert_cur.lastrowid)

        if report_data:
            con.execute(
                """
                INSERT OR REPLACE INTO reports (
                    event_id, title, executive_summary, attack_narrative,
                    mitre_json, iocs_json, containment_json, llm_provider,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    report_data.get("title", alert_title),
                    report_data.get("executive_summary", summary),
                    report_data.get("attack_narrative", summary),
                    json.dumps(report_data.get("mitre", {})),
                    json.dumps(iocs),
                    json.dumps(recommended_actions),
                    report_data.get("provider", "deterministic-soc-engine"),
                    timestamp,
                    now_iso,
                ),
            )

    return event_id, alert_id


def list_events(limit: int = 100, db_path: Path | None = None) -> list[dict[str, Any]]:
    safe_limit = max(1, min(limit, 500))
    with connect(db_path) as con:
        rows = con.execute(
            """
            SELECT e.*, a.id AS alert_id, a.status AS alert_status,
                   CASE WHEN b.active = 1 THEN 1 ELSE 0 END AS is_blocked
            FROM events e
            LEFT JOIN alerts a ON a.event_id = e.id
            LEFT JOIN blocked_ips b ON b.ip = e.source_ip AND b.active = 1
            ORDER BY e.id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
    return [_deserialize_event(r) for r in rows]


def get_event(event_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    with connect(db_path) as con:
        row = con.execute(
            """
            SELECT e.*, a.id AS alert_id, a.status AS alert_status,
                   a.assigned_to, a.notes, a.analyst_verdict,
                   CASE WHEN b.active = 1 THEN 1 ELSE 0 END AS is_blocked
            FROM events e
            LEFT JOIN alerts a ON a.event_id = e.id
            LEFT JOIN blocked_ips b ON b.ip = e.source_ip AND b.active = 1
            WHERE e.id = ?
            """,
            (event_id,),
        ).fetchone()
    return _deserialize_event(row) if row else None


def list_alerts(
    *,
    limit: int = 100,
    severity: str | None = None,
    status: str | None = None,
    attack_type: str | None = None,
    protocol: str | None = None,
    search: str | None = None,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []

    if severity:
        clauses.append("a.severity = ?")
        params.append(severity.lower())
    if status:
        clauses.append("a.status = ?")
        params.append(status.lower())
    if attack_type:
        clauses.append("e.attack_type = ?")
        params.append(attack_type.lower())
    if protocol:
        clauses.append("LOWER(e.protocol) = ?")
        params.append(protocol.lower())
    if search:
        like = f"%{search.strip()}%"
        clauses.append(
            "(e.source_ip LIKE ? OR e.shell_command LIKE ? OR e.payload_url LIKE ? "
            "OR e.mitre_technique LIKE ? OR a.title LIKE ? OR e.summary LIKE ?)"
        )
        params.extend([like, like, like, like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    safe_limit = max(1, min(limit, 500))
    params.append(safe_limit)

    with connect(db_path) as con:
        rows = con.execute(
            f"""
            SELECT a.id AS alert_id,
                   a.event_id,
                   a.title,
                   a.status,
                   a.assigned_to,
                   a.notes,
                   a.analyst_verdict,
                   a.created_at,
                   a.updated_at,
                   e.timestamp,
                   e.source_ip,
                   e.protocol,
                   e.event_type,
                   e.failed_logins,
                   e.unique_ports,
                   e.shell_command,
                   e.payload_url,
                   e.attack_type,
                   e.confidence,
                   e.risk_score,
                   e.severity,
                   e.tactic,
                   e.mitre_technique,
                   e.iocs,
                   e.summary,
                   e.sensor_name,
                   e.destination_port,
                   e.username,
                   e.recommended_actions,
                   e.llm_analysis,
                   e.ml_breakdown,
                   CASE WHEN b.active = 1 THEN 1 ELSE 0 END AS is_blocked
            FROM alerts a
            JOIN events e ON e.id = a.event_id
            LEFT JOIN blocked_ips b ON b.ip = e.source_ip AND b.active = 1
            {where_sql}
            ORDER BY a.id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()

    results = []
    for r in rows:
        item = _deserialize_event(r)
        # Keep `id` as event_id for legacy frontend/clients and expose `alert_id` explicitly
        item["id"] = item["event_id"]
        item["is_blocked"] = bool(item.get("is_blocked"))
        results.append(item)
    return results


def get_alert(alert_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    with connect(db_path) as con:
        row = con.execute(
            """
            SELECT a.id AS alert_id,
                   a.event_id,
                   a.title,
                   a.status,
                   a.assigned_to,
                   a.notes,
                   a.analyst_verdict,
                   a.created_at,
                   a.updated_at,
                   e.*,
                   CASE WHEN b.active = 1 THEN 1 ELSE 0 END AS is_blocked
            FROM alerts a
            JOIN events e ON e.id = a.event_id
            LEFT JOIN blocked_ips b ON b.ip = e.source_ip AND b.active = 1
            WHERE a.id = ? OR a.event_id = ?
            LIMIT 1
            """,
            (alert_id, alert_id),
        ).fetchone()
    if not row:
        return None
    item = _deserialize_event(row)
    item["is_blocked"] = bool(item.get("is_blocked"))
    return item


def update_alert(
    alert_id: int,
    *,
    status: str | None = None,
    assigned_to: str | None = None,
    notes: str | None = None,
    analyst_verdict: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    updates: list[str] = []
    params: list[Any] = []

    if status is not None:
        updates.append("status = ?")
        params.append(status)
    if assigned_to is not None:
        updates.append("assigned_to = ?")
        params.append(assigned_to)
    if notes is not None:
        updates.append("notes = ?")
        params.append(notes)
    if analyst_verdict is not None:
        updates.append("analyst_verdict = ?")
        params.append(analyst_verdict)

    if not updates:
        return get_alert(alert_id, db_path=db_path)

    updates.append("updated_at = ?")
    params.append(utc_now_iso())
    params.extend([alert_id, alert_id])

    with connect(db_path) as con:
        con.execute(
            f"UPDATE alerts SET {', '.join(updates)} WHERE id = ? OR event_id = ?",
            params,
        )
    return get_alert(alert_id, db_path=db_path)


def bulk_update_alerts(
    alert_ids: list[int],
    *,
    status: str,
    assigned_to: str | None = None,
    notes: str | None = None,
    db_path: Path | None = None,
) -> int:
    if not alert_ids:
        return 0
    placeholders = ",".join("?" for _ in alert_ids)
    updates = ["status = ?", "updated_at = ?"]
    params: list[Any] = [status, utc_now_iso()]
    if assigned_to is not None:
        updates.append("assigned_to = ?")
        params.append(assigned_to)
    if notes is not None:
        updates.append("notes = ?")
        params.append(notes)
    params.extend(alert_ids)

    with connect(db_path) as con:
        cur = con.execute(
            f"UPDATE alerts SET {', '.join(updates)} WHERE id IN ({placeholders})",
            params,
        )
        return int(cur.rowcount)


def block_ip(
    *,
    ip: str,
    reason: str,
    risk_score: int = 80,
    blocked_by: str = "soc-analyst",
    duration_hours: int | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    expires_at = (
        (now + timedelta(hours=duration_hours)).isoformat()
        if duration_hours
        else ""
    )
    now_iso = now.isoformat()
    with connect(db_path) as con:
        con.execute(
            """
            INSERT INTO blocked_ips (ip, reason, risk_score, blocked_by, blocked_at, expires_at, active)
            VALUES (?, ?, ?, ?, ?, ?, 1)
            ON CONFLICT(ip) DO UPDATE SET
                reason = excluded.reason,
                risk_score = excluded.risk_score,
                blocked_by = excluded.blocked_by,
                blocked_at = excluded.blocked_at,
                expires_at = excluded.expires_at,
                active = 1
            """,
            (ip, reason, risk_score, blocked_by, now_iso, expires_at),
        )
        row = con.execute("SELECT * FROM blocked_ips WHERE ip = ?", (ip,)).fetchone()
    return dict(row)


def unblock_ip(ip: str, db_path: Path | None = None) -> bool:
    with connect(db_path) as con:
        cur = con.execute(
            "UPDATE blocked_ips SET active = 0 WHERE ip = ? AND active = 1",
            (ip,),
        )
        return cur.rowcount > 0


def list_blocked_ips(active_only: bool = True, db_path: Path | None = None) -> list[dict[str, Any]]:
    where = "WHERE active = 1" if active_only else ""
    with connect(db_path) as con:
        rows = con.execute(
            f"SELECT * FROM blocked_ips {where} ORDER BY blocked_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def is_ip_blocked(ip: str, db_path: Path | None = None) -> bool:
    with connect(db_path) as con:
        row = con.execute(
            "SELECT 1 FROM blocked_ips WHERE ip = ? AND active = 1", (ip,)
        ).fetchone()
    return row is not None


def upsert_report(
    *,
    event_id: int,
    title: str,
    executive_summary: str,
    attack_narrative: str,
    mitre: dict[str, Any],
    iocs: dict[str, Any],
    containment: list[str],
    llm_provider: str,
    llm_analysis: dict[str, Any] | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    now_iso = utc_now_iso()
    with connect(db_path) as con:
        con.execute(
            """
            INSERT INTO reports (
                event_id, title, executive_summary, attack_narrative,
                mitre_json, iocs_json, containment_json, llm_provider,
                created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_id) DO UPDATE SET
                title = excluded.title,
                executive_summary = excluded.executive_summary,
                attack_narrative = excluded.attack_narrative,
                mitre_json = excluded.mitre_json,
                iocs_json = excluded.iocs_json,
                containment_json = excluded.containment_json,
                llm_provider = excluded.llm_provider,
                updated_at = excluded.updated_at
            """,
            (
                event_id,
                title,
                executive_summary,
                attack_narrative,
                json.dumps(mitre),
                json.dumps(iocs),
                json.dumps(containment),
                llm_provider,
                now_iso,
                now_iso,
            ),
        )
        if llm_analysis is not None:
            con.execute(
                "UPDATE events SET llm_analysis = ? WHERE id = ?",
                (json.dumps(llm_analysis), event_id),
            )
        row = con.execute(
            "SELECT * FROM reports WHERE event_id = ?", (event_id,)
        ).fetchone()
    return _deserialize_report(row)


def _deserialize_report(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["mitre"] = safe_json_loads(d.pop("mitre_json", "{}"), {})
    d["iocs"] = safe_json_loads(d.pop("iocs_json", "{}"), {})
    d["containment"] = safe_json_loads(d.pop("containment_json", "[]"), [])
    return d


def get_report_by_event_id(event_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    with connect(db_path) as con:
        row = con.execute(
            "SELECT * FROM reports WHERE event_id = ?", (event_id,)
        ).fetchone()
    return _deserialize_report(row) if row else None


def list_reports(limit: int = 100, db_path: Path | None = None) -> list[dict[str, Any]]:
    safe_limit = max(1, min(limit, 500))
    with connect(db_path) as con:
        rows = con.execute(
            """
            SELECT e.*, a.id AS alert_id, a.status AS alert_status,
                   r.title AS report_title, r.executive_summary, r.attack_narrative,
                   r.llm_provider, r.updated_at AS report_updated_at
            FROM events e
            LEFT JOIN alerts a ON a.event_id = e.id
            LEFT JOIN reports r ON r.event_id = e.id
            ORDER BY e.id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
    return [_deserialize_event(r) for r in rows]


def get_dashboard_stats(db_path: Path | None = None) -> dict[str, Any]:
    with connect(db_path) as con:
        total = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        critical = con.execute(
            "SELECT COUNT(*) FROM events WHERE severity = 'critical'"
        ).fetchone()[0]
        high = con.execute(
            "SELECT COUNT(*) FROM events WHERE severity = 'high'"
        ).fetchone()[0]
        medium = con.execute(
            "SELECT COUNT(*) FROM events WHERE severity = 'medium'"
        ).fetchone()[0]
        low = con.execute(
            "SELECT COUNT(*) FROM events WHERE severity = 'low'"
        ).fetchone()[0]

        avg_risk_row = con.execute(
            "SELECT COALESCE(AVG(risk_score), 0), COALESCE(AVG(confidence), 0) FROM events"
        ).fetchone()

        open_alerts = con.execute(
            "SELECT COUNT(*) FROM alerts WHERE status IN ('open', 'investigating')"
        ).fetchone()[0]
        resolved_alerts = con.execute(
            "SELECT COUNT(*) FROM alerts WHERE status IN ('resolved', 'false_positive')"
        ).fetchone()[0]
        blocked_count = con.execute(
            "SELECT COUNT(*) FROM blocked_ips WHERE active = 1"
        ).fetchone()[0]
        unique_ips = con.execute(
            "SELECT COUNT(DISTINCT source_ip) FROM events"
        ).fetchone()[0]

        kinds = con.execute(
            """
            SELECT attack_type, COUNT(*) AS count
            FROM events
            GROUP BY attack_type
            ORDER BY count DESC
            """
        ).fetchall()

        protocols = con.execute(
            """
            SELECT LOWER(COALESCE(NULLIF(protocol, ''), 'unknown')) AS protocol,
                   COUNT(*) AS count
            FROM events
            GROUP BY LOWER(COALESCE(NULLIF(protocol, ''), 'unknown'))
            ORDER BY count DESC
            """
        ).fetchall()

        top_ips = con.execute(
            """
            SELECT e.source_ip,
                   COUNT(*) AS event_count,
                   MAX(e.risk_score) AS max_risk,
                   ROUND(AVG(e.risk_score), 1) AS avg_risk,
                   MAX(e.timestamp) AS last_seen,
                   GROUP_CONCAT(DISTINCT e.attack_type) AS attack_types,
                   CASE WHEN b.active = 1 THEN 1 ELSE 0 END AS is_blocked
            FROM events e
            LEFT JOIN blocked_ips b ON b.ip = e.source_ip AND b.active = 1
            GROUP BY e.source_ip
            ORDER BY event_count DESC, max_risk DESC
            LIMIT 10
            """
        ).fetchall()

        mitre_counts = con.execute(
            """
            SELECT mitre_technique,
                   COALESCE(NULLIF(tactic, ''), 'Discovery') AS tactic,
                   COUNT(*) AS count
            FROM events
            GROUP BY mitre_technique, tactic
            ORDER BY count DESC
            LIMIT 10
            """
        ).fetchall()

        timeline = con.execute(
            """
            SELECT substr(timestamp, 1, 13) || ':00Z' AS bucket,
                   COUNT(*) AS total,
                   SUM(CASE WHEN severity IN ('critical', 'high') THEN 1 ELSE 0 END) AS high_severity
            FROM events
            WHERE timestamp IS NOT NULL AND timestamp != ''
            GROUP BY substr(timestamp, 1, 13)
            ORDER BY bucket DESC
            LIMIT 24
            """
        ).fetchall()

    return {
        "total_events": int(total),
        "critical": int(critical),
        "high": int(high),
        "medium": int(medium),
        "low": int(low),
        "open_alerts": int(open_alerts),
        "resolved_alerts": int(resolved_alerts),
        "blocked_ips": int(blocked_count),
        "unique_source_ips": int(unique_ips),
        "avg_risk_score": round(float(avg_risk_row[0]), 1),
        "avg_confidence": round(float(avg_risk_row[1]), 4),
        "attack_types": [dict(x) for x in kinds],
        "protocols": [dict(x) for x in protocols],
        "top_attackers": [
            {
                **dict(r),
                "is_blocked": bool(r["is_blocked"]),
                "attack_types": (r["attack_types"] or "").split(","),
            }
            for r in top_ips
        ],
        "mitre_techniques": [dict(r) for r in mitre_counts],
        "timeline": [dict(r) for r in reversed(timeline)],
        "severity_distribution": {
            "critical": int(critical),
            "high": int(high),
            "medium": int(medium),
            "low": int(low),
        },
    }


def reset_data(db_path: Path | None = None) -> dict[str, int]:
    """Delete all telemetry (events, alerts, reports, blocklist). Used by the demo reset."""
    with connect(db_path) as con:
        counts = {
            "events": con.execute("SELECT COUNT(*) FROM events").fetchone()[0],
            "blocked_ips": con.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0],
        }
        for table in ("reports", "alerts", "blocked_ips", "events"):
            con.execute(f"DELETE FROM {table}")
    return counts
