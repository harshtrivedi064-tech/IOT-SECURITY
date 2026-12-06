# SentinelIoT — Honeypot-to-Threat-Intel SOC Platform

A complete, real-time IoT security monitoring, multi-protocol honeypot, ML attack classification, risk scoring, and Threat Intelligence SOC platform.

## Features

- **Embedded Multi-Protocol IoT Honeypots (`asyncio`)**:
  - **Telnet (`127.0.0.1:2323`)**: BusyBox / router shell login & post-auth command capture
  - **Dropbear SSH (`127.0.0.1:2222`)**: SSH banner & payload/authentication probe capture
  - **IoT Router HTTP (`127.0.0.1:8088`)**: Router admin endpoints (`/cgi-bin/luci`, exploit & command injection capture)
  - **MQTT Broker (`127.0.0.1:18830`)**: MQTT `CONNECT` / `CONNACK` handshake & client telemetry capture
- **Telemetry Normalization & Storage**:
  - Canonical event normalization (`backend/app/collector/normalizer.py`), raw JSONL append (`storage/logs/honeypot_events.jsonl`), and SQLite persistence (`storage/threat_intel.db`) with events, alerts, blocked IPs, and threat reports.
- **ML Attack Classifier & Multi-Factor Risk Engine**:
  - Pure-Python nearest-centroid classifier (`brute_force`, `port_scan`, `malware_drop`, `command_injection`, `suspicious_activity`) with per-class probability & feature explainability.
  - Multi-factor risk scorer factoring failed logins, unique ports, dangerous shell tokens, payload URLs, IoT protocol exposure, ML confidence, and repeat-offender IP history.
- **Threat Intelligence Engine**:
  - IOC extraction (IPv4, URLs, domains, MD5/SHA1/SHA256 hashes, CVEs, IoT botnet signatures like Mirai/Mozi/Gafgyt/Hajime).
  - MITRE ATT&CK tactic/technique mapping (`T1110`, `T1046`, `T1105`, `T1059.004`, `T1190`, `T1082`).
  - Optional Gemini / OpenAI LLM enrichment (`GEMINI_API_KEY` or `OPENAI_API_KEY` in `backend/.env`) with automatic deterministic SOC analyst fallback.
  - Incident dossier & SOC briefing exports in Markdown, JSON, and CSV.
- **Professional SOC Web Dashboard (`frontend/`)**:
  - **Live Overview (`/index.html`)**: WebSocket real-time streaming, KPI cards, attack timeline chart, category breakdown, embedded sensor controls, live TCP sensor probe tool, JSONL upload, and event inspection drawer.
  - **Alert Triage & Containment (`/alerts.html`)**: Filtering, bulk status triage (`open`, `investigating`, `resolved`, `false_positive`), analyst notes/verdict, and active IP blocklist management.
  - **Threat Reports & ML (`/reports.html`)**: Incident dossiers, MITRE/IOC breakdown, one-click re-analysis, Markdown/JSON/CSV/Print export, and ML diagnostics/retraining.

## Quick Start

From the `backend` directory:

```powershell
python -m uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000` for the SOC Dashboard, or `http://127.0.0.1:8000/docs` for the OpenAPI docs.

### Train / Retrain the ML Classifier

```powershell
Set-Location backend
python -m app.ml_engine.dataset
python -m app.ml_engine.train
```

### Generate Simulated Traffic or Probe Real Honeypot Sockets

```powershell
python scripts/generate_demo_logs.py --count 8 --probe-sockets
```

### Run Automated Tests

```powershell
python -m unittest discover -s backend/tests -v
```
## 👥 Contributors

- **Harsh Trivedi** – Project Lead & Developer
## 👥 Contributors

- **Harsh Trivedi** – Project Lead & Developer
