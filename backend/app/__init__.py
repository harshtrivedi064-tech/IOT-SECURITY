
import json
import re
import sqlite3

from pathlib import Path
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.ml_engine.classifier import classify


# ==========================================
# 1. PROJECT CONFIGURATION
# ==========================================

ROOT = Path(__file__).resolve().parents[2]

DB = ROOT / "storage" / "threat_intel.db"

LOG = ROOT / "storage" / "logs" / "honeypot_events.jsonl"

app = FastAPI(
    title="Honeypot-to-Threat-Intel API",
    version="1.0"
)


# ==========================================
# 2. EVENT DATA MODEL
# ==========================================

class Event(BaseModel):

    source_ip: str = Field(
        min_length=3,
        max_length=64
    )

    protocol: str = "unknown"

    event_type: str = "connection"

    failed_logins: int = Field(
        default=0,
        ge=0,
        le=100000
    )

    unique_ports: int = Field(
        default=0,
        ge=0,
        le=65535
    )

    shell_command: str = Field(
        default="",
        max_length=2000
    )

    payload_url: str = Field(
        default="",
        max_length=2000
    )


# ==========================================
# 3. DATABASE CONNECTION
# ==========================================

def connect():

    DB.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    con = sqlite3.connect(DB)

    con.row_factory = sqlite3.Row

    return con


# ==========================================
# 4. DATABASE INITIALIZATION
# ==========================================

@app.on_event("startup")
def startup():

    with connect() as con:

        con.execute("""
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
        """)


# ==========================================
# 6. RISK SCORING ENGINE
# ==========================================

def analyze(e, attack, confidence):

    risk = 10

    risk += min(e.failed_logins * 5, 35)

    risk += min(e.unique_ports * 3, 25)

    if e.shell_command:

        risk += 15

    if e.payload_url:

        risk += 20

    risk = min(
        100,
        int(risk * (0.7 + 0.3 * confidence))
    )

    if risk >= 80:

        severity = "critical"

    elif risk >= 60:

        severity = "high"

    elif risk >= 35:

        severity = "medium"

    else:

        severity = "low"


    # ======================================
    # 7. MITRE ATT&CK MAPPING
    # ======================================

    mapping = {

        "brute_force": (
            "Credential Access",
            "T1110"
        ),

        "port_scan": (
            "Reconnaissance",
            "T1046"
        ),

        "malware_drop": (
            "Execution",
            "T1105"
        ),

        "command_injection": (
            "Execution",
            "T1059"
        ),

        "suspicious_activity": (
            "Discovery",
            "T1082"
        )
    }

    tactic, technique = mapping[attack]


    # ======================================
    # 8. IOC EXTRACTION
    # ======================================

    text = e.shell_command + " " + e.payload_url

    iocs = {

        "source_ip": e.source_ip,

        "ips": sorted(set(
            re.findall(
                r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                text
            )
        )),

        "urls": sorted(set(
            re.findall(
                r"https?://[^\s'\"<>]+",
                text
            )
        )),

        "hashes": sorted(set(
            re.findall(
                r"\b[a-fA-F0-9]{32,64}\b",
                text
            )
        ))
    }


    # ======================================
    # 9. THREAT INTELLIGENCE REPORT
    # ======================================

    summary = (

        f"Detected {attack.replace('_',' ')} "

        f"from {e.source_ip}. "

        f"Risk {risk}/100. "

        f"Protocol {e.protocol}; "

        f"failed logins {e.failed_logins}; "

        f"unique ports {e.unique_ports}. "

        f"MITRE ATT&CK {technique} ({tactic}). "

        "Validate the source and preserve logs before containment."

    )

    return (
        risk,
        severity,
        technique,
        iocs,
        summary,
        tactic
    )


# ==========================================
# 10. EVENT INGESTION API
# ==========================================

@app.post("/api/ingest")
def ingest(e: Event):

    timestamp = datetime.now(
        timezone.utc
    ).isoformat()

    normalized = e.model_dump()

    normalized["timestamp"] = timestamp


    # Save raw telemetry

    LOG.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with LOG.open(
        "a",
        encoding="utf-8"
    ) as f:

        f.write(
            json.dumps(normalized) + "\n"
        )


    # Classify attack

    attack, confidence = classify(e)


    # Analyze threat

    risk, severity, technique, iocs, summary, tactic = analyze(
        e,
        attack,
        confidence
    )


    # Store in database

    with connect() as con:

        cur = con.execute("""

        INSERT INTO events (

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
            iocs,
            summary

        )

        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

        """, (

            timestamp,
            e.source_ip,
            e.protocol,
            e.event_type,
            e.failed_logins,
            e.unique_ports,
            e.shell_command,
            e.payload_url,
            attack,
            confidence,
            risk,
            severity,
            technique,
            json.dumps(iocs),
            summary

        ))

        event_id = cur.lastrowid


    return {

        "id": event_id,

        "attack_type": attack,

        "confidence": confidence,

        "risk_score": risk,

        "severity": severity,

        "mitre": {

            "tactic": tactic,

            "technique_id": technique

        },

        "iocs": iocs,

        "summary": summary,

        "recommended_actions": [

            "Review related sessions and source IP.",

            "Preserve original telemetry.",

            "Check exposed IoT services and rotate default credentials."

        ]

    }


# ==========================================
# 11. ALERT API
# ==========================================

@app.get("/api/alerts")
def alerts(limit: int = 100):

    with connect() as con:

        rows = con.execute(

            "SELECT * FROM events ORDER BY id DESC LIMIT ?",

            (max(1, min(limit, 500)),)

        ).fetchall()

    return [
        dict(r) for r in rows
    ]


# ==========================================
# 12. DASHBOARD STATISTICS API
# ==========================================

@app.get("/api/stats")
def stats():

    with connect() as con:

        total = con.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        critical = con.execute(
            "SELECT COUNT(*) FROM events WHERE severity='critical'"
        ).fetchone()[0]

        high = con.execute(
            "SELECT COUNT(*) FROM events WHERE severity='high'"
        ).fetchone()[0]

        kinds = con.execute(
            """
            SELECT attack_type, COUNT(*) count
            FROM events
            GROUP BY attack_type
            """
        ).fetchall()

    return {

        "total_events": total,

        "critical": critical,

        "high": high,

        "attack_types": [
            dict(x) for x in kinds
        ]

    }


# ==========================================
# 13. REPORT API
# ==========================================

@app.get("/api/reports/{event_id}")
def report(event_id: int):

    with connect() as con:

        row = con.execute(

            "SELECT * FROM events WHERE id=?",

            (event_id,)

        ).fetchone()

    if row is None:

        raise HTTPException(
            404,
            "Report not found"
        )

    result = dict(row)

    result["iocs"] = json.loads(
        result["iocs"]
    )

    return result


# ==========================================
# 14. HEALTH CHECK
# ==========================================

@app.get("/api/health")
def health():

    return {
        "status": "ok"
    }


# ==========================================
# 15. FRONTEND CONNECTION
# ==========================================

FRONTEND = ROOT / "frontend"

if FRONTEND.exists():

    app.mount(
        "/",
        StaticFiles(
            directory=FRONTEND,
            html=True
        ),
        name="frontend"
    )
