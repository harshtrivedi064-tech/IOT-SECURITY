# Architecture

```mermaid
flowchart LR
  A[Attackers / botnets] -->|Telnet · SSH · HTTP · MQTT| H[Honeypot sensors<br/>fake IoT devices]
  H --> T[Behaviour tracker<br/>5-min window]
  T --> N[Normalizer]
  N --> ML[ML classifier<br/>GNB / centroid + novelty]
  ML --> R[Risk engine 0-100]
  R --> I[IOC · MITRE · LLM narrative]
  I --> DB[(SQLite)]
  R -->|risk ≥ threshold| AB[Auto-block]
  AB --> DB
  DB -.enforced at sockets.-> H
  DB --> E[Intel engine<br/>profiles · campaigns · ATT&CK]
  E --> F[Feeds: blocklist · IOC CSV · STIX 2.1]
  DB --> UI[SOC dashboard<br/>WebSocket live stream]
  E --> UI
```

## Modules
| Path | Responsibility |
|---|---|
| `collector/honeypot.py` | Sensors, admission control (blocklist + connection cap), behaviour windowing, MQTT parser, real SSH via asyncssh |
| `collector/shell_emulator.py` | Canned BusyBox responses; never executes or fetches anything |
| `collector/log_collector.py` | The pipeline (`process_event`), WebSocket broadcast, auto-containment |
| `ml_engine/` | Dataset generator, features, classifiers, training/CV, JSON model |
| `threat_intel/` | IOC extraction, MITRE mapping, LLM analyser, **intel engine** (profiles, campaigns, feeds, STIX) |
| `demo/` | Safe scripted scenarios (RFC 5737 IPs), simulator, first-run seeding |
| `api/` | REST + WebSocket routers |
| `frontend/` | Static SOC UI (overview, triage, reports/ML, intel feed) |

## Safety design
* Attacker input is only ever **stored**; the shell emulator is a lookup table, download commands are never fetched.
* Models are JSON, not pickle. Inputs are length-capped and control characters stripped.
* CORS restricted to configured origins, security headers, per-client rate limit on write endpoints, optional API key.
* Private/loopback addresses are never auto-blocked or exported to feeds.
