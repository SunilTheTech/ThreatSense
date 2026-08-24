# ThreatSense v2.0 — Banking & Fintech Security Platform

AI-powered unified threat detection platform combining real-time telemetry analysis,
ML-based anomaly detection, and 8 dedicated banking/fintech security modules.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        ThreatSense v2.0                         │
├─────────────┬───────────────────────────────────────────────────┤
│  Core Engine│  ML Ensemble: IsolationForest + RF + GBT + LSTM   │
│             │  Telemetry ingestion · Behaviour profiling         │
│             │  Real-time SSE streaming · Alert rules             │
├─────────────┼───────────────────────────────────────────────────┤
│  Module 1   │  Fraud Detection — card fraud, ATO, device FP,    │
│             │  BIN attack, impossible travel, velocity rules     │
├─────────────┼───────────────────────────────────────────────────┤
│  Module 2   │  AML — FATF typologies, OFAC/UN watchlist,        │
│             │  SAR/STR generation, customer risk rating (CRR)    │
├─────────────┼───────────────────────────────────────────────────┤
│  Module 3   │  Compliance — Immutable audit logs (SHA-256 chain),│
│             │  PCI-DSS v4.0, RBI CSF, DPDP Act 2023             │
├─────────────┼───────────────────────────────────────────────────┤
│  Module 4   │  Identity — Adaptive MFA, Zero Trust per-request, │
│             │  UPI fraud (SIM-swap, VPA enum, collect fraud)     │
├─────────────┼───────────────────────────────────────────────────┤
│  Module 5   │  API Security — ML abuse detection, bot scoring,   │
│             │  FAPI 2.0 validation, certificate monitoring        │
├─────────────┼───────────────────────────────────────────────────┤
│  Module 6   │  Threat Intel — IOC enrichment, STIX/TAXII,       │
│             │  VirusTotal, AbuseIPDB, Shodan, HIBP, CERT-In     │
├─────────────┼───────────────────────────────────────────────────┤
│  Module 7   │  SIEM — Splunk HEC/CIM, IBM QRadar DSM/CEF,      │
│             │  Microsoft Sentinel, OCSF schema, SOAR webhooks    │
├─────────────┼───────────────────────────────────────────────────┤
│  Module 8   │  Incident Response — SOAR playbooks, containment,  │
│             │  digital forensics, CERT-In/RBI breach notify      │
└─────────────┴───────────────────────────────────────────────────┘
```

---

## Tech Stack

| Layer             | Technology                                          |
|-------------------|-----------------------------------------------------|
| API Framework     | FastAPI 0.104 + Uvicorn (async, ASGI)               |
| ML Engine         | scikit-learn 1.3 + PyTorch 2.1 + SHAP               |
| Primary DB        | PostgreSQL 15 (asyncpg + SQLAlchemy 2.0 async)      |
| Time-series DB    | InfluxDB 2.7                                        |
| Cache / Broker    | Redis 7                                             |
| Message Queue     | Apache Kafka (Confluent 7.5)                        |
| Search / Watchlist| Elasticsearch 8.11                                  |
| Task Scheduler    | Celery 5.3 + Celery Beat                            |
| Observability     | Prometheus + Grafana + OpenTelemetry                |
| Containerisation  | Docker + Docker Compose                             |
| Auth              | JWT (python-jose) + bcrypt                          |
| Compliance        | STIX2, TAXII2, NetworkX, GeoIP2                     |

---

## Project Structure

```
threatsense/
├── backend/
│   ├── main.py                        ← FastAPI app + all 13 routers
│   ├── core/
│   │   ├── config.py                  ← All env-driven settings
│   │   ├── security.py                ← JWT + password hashing
│   │   └── events.py                  ← App startup / shutdown
│   ├── db/
│   │   ├── session.py                 ← Async SQLAlchemy engine
│   │   ├── models.py                  ← Core ORM models
│   │   └── banking_models.py          ← Banking module ORM models
│   ├── ml/
│   │   └── engine.py                  ← IsolationForest+RF+GBT+LSTM
│   ├── services/
│   │   ├── feature_engineering.py     ← Telemetry → feature vector
│   │   └── threat_service.py          ← Threat persistence + routing
│   ├── modules/
│   │   ├── fraud/engine.py            ← Real-time fraud scoring
│   │   ├── aml/engine.py              ← AML + watchlist + SAR
│   │   ├── compliance/engine.py       ← Audit logs + PCI + DPDP
│   │   ├── identity/engine.py         ← Adaptive MFA + Zero Trust
│   │   ├── api_security/engine.py     ← API abuse + bot + FAPI 2.0
│   │   ├── threat_intel/engine.py     ← IOC enrichment + STIX
│   │   ├── siem/engine.py             ← Splunk / QRadar / Sentinel
│   │   └── incident/engine.py         ← Playbooks + containment
│   ├── api/routes/
│   │   ├── telemetry.py               ← POST /ingest, /batch, /stream
│   │   ├── threats.py                 ← Threats + Analytics
│   │   ├── users.py                   ← Auth + user management
│   │   ├── alerts.py                  ← Alert rules CRUD
│   │   ├── fraud.py                   ← /fraud/* endpoints
│   │   └── banking_modules.py         ← /aml /compliance /identity
│   │                                     /api-security /threat-intel
│   │                                     /siem /incidents
│   ├── worker/tasks.py                ← 12 Celery scheduled tasks
│   ├── requirements.txt
│   ├── Dockerfile
│   └── .env.example
├── alembic/
│   ├── env.py
│   └── versions/
├── alembic.ini
├── infra/
│   ├── prometheus/prometheus.yml
│   └── grafana/dashboards/
├── docker-compose.yml
├── Makefile
└── README.md
```

---

## Quick Start

### Prerequisites
- Docker 24+ and Docker Compose 2+
- Python 3.11+ (for local development)
- 8 GB RAM minimum (16 GB recommended for ML training)

### 1 — Clone and configure
```bash
git clone https://github.com/your-org/threatsense.git
cd threatsense
cp backend/.env.example backend/.env
# Edit backend/.env — set SECRET_KEY, DB passwords, API keys
```

### 2 — Start all infrastructure
```bash
make infra
# Starts: PostgreSQL, Redis, Kafka, InfluxDB, Elasticsearch
```

### 3 — Run database migrations
```bash
make migrate
```

### 4 — Start the full stack
```bash
make up
# OR for local development:
make dev
```

### 5 — Verify
```bash
curl http://localhost:8000/health
curl http://localhost:8000/api/v1/capabilities
```

| Service       | URL                         | Credentials     |
|---------------|-----------------------------|-----------------|
| API + Swagger | http://localhost:8000/api/docs | —            |
| Grafana       | http://localhost:3001        | admin / admin   |
| Prometheus    | http://localhost:9090        | —               |
| InfluxDB      | http://localhost:8086        | admin / adminpassword |
| Kafka UI      | (add kafkaui service)        | —               |

---

## API Reference — Key Endpoints

### Core ThreatSense
```
POST   /api/v1/telemetry/ingest          Ingest single event
POST   /api/v1/telemetry/batch           Ingest up to 500 events
GET    /api/v1/telemetry/stream          SSE real-time stream
GET    /api/v1/threats/summary           Dashboard counts
GET    /api/v1/threats/                  List threats (filter by severity/type)
PATCH  /api/v1/threats/{id}             Update status / assign
GET    /api/v1/analytics/risk-scores     Top risky users
GET    /api/v1/analytics/timeline        Daily threat trend (7/30/90d)
GET    /api/v1/analytics/behaviour/{uid} User behaviour profile
```

### Module 1 — Fraud
```
POST   /api/v1/fraud/score               Real-time fraud score (<100ms)
GET    /api/v1/fraud/events              Fraud event history
GET    /api/v1/fraud/summary             Aggregated fraud stats
POST   /api/v1/fraud/confirm/{id}        Analyst confirms fraud
GET    /api/v1/fraud/device/{id}         Device risk profile
```

### Module 2 — AML
```
POST   /api/v1/aml/screen-transaction    Full AML pipeline on a txn
GET    /api/v1/aml/cases                 List AML cases
GET    /api/v1/aml/cases/{id}/sar        Generate SAR/STR narrative
POST   /api/v1/aml/watchlist/screen      Fuzzy name + ID screening
POST   /api/v1/aml/customer/{id}/rate    Compute customer risk rating
```

### Module 3 — Compliance
```
POST   /api/v1/compliance/audit/log      Write immutable audit event
GET    /api/v1/compliance/audit/verify   Verify SHA-256 chain integrity
POST   /api/v1/compliance/reports/pci-dss  PCI-DSS v4.0 scorecard
GET    /api/v1/compliance/reports/rbi    RBI IS Audit readiness report
POST   /api/v1/compliance/dpdp/dsr       Create Data Subject Request
GET    /api/v1/compliance/dpdp/overdue   Overdue DSRs (statutory breach)
```

### Module 4 — Identity
```
POST   /api/v1/identity/mfa/decide       Risk-based MFA decision
POST   /api/v1/identity/zero-trust/evaluate  Per-request ZT verdict
POST   /api/v1/identity/upi/check-sim-swap   UPI SIM-swap detection
POST   /api/v1/identity/upi/check-vpa-enumeration  VPA attack check
```

### Module 5 — API Security
```
POST   /api/v1/api-security/check        Score an API request for abuse
POST   /api/v1/api-security/bot-score    Bot probability scoring
POST   /api/v1/api-security/fapi/validate  FAPI 2.0 compliance check
POST   /api/v1/api-security/cert/check   TLS certificate risk check
```

### Module 6 — Threat Intelligence
```
POST   /api/v1/threat-intel/enrich       Enrich IOC (IP/domain/hash)
POST   /api/v1/threat-intel/feeds/ingest Bulk IOC feed ingestion
GET    /api/v1/threat-intel/iocs         List active IOCs
POST   /api/v1/threat-intel/credentials/check   HIBP credential check
POST   /api/v1/threat-intel/credentials/bulk-check  Bulk email scan
```

### Module 7 — SIEM
```
POST   /api/v1/siem/dispatch             Push threat to all SIEMs
GET    /api/v1/siem/format/ocsf/{id}    OCSF 1.0 formatted event
GET    /api/v1/siem/format/cef/{id}     CEF formatted event
```

### Module 8 — Incident Response
```
GET    /api/v1/incidents/                List incidents
GET    /api/v1/incidents/{id}            Get incident detail
POST   /api/v1/incidents/{id}/contain    Execute containment action
GET    /api/v1/incidents/{id}/summary    LLM executive summary
POST   /api/v1/incidents/notify/cert-in  CERT-In breach notification
POST   /api/v1/incidents/notify/rbi      RBI breach notification
GET    /api/v1/incidents/{id}/playbooks  Playbook execution history
```

---

## Celery Scheduled Tasks

| Task                         | Schedule         | Description                              |
|------------------------------|------------------|------------------------------------------|
| retrain_models               | Daily 02:00 UTC  | Retrain ML ensemble on 30d telemetry     |
| update_behaviour_profiles    | Every 30 min     | Recompute user behaviour baselines       |
| compute_risk_scores          | Every 15 min     | EMA user risk score update               |
| refresh_ioc_feeds            | Every 6 hours    | Pull Emerging Threats, CERT-In IOCs      |
| scan_credential_exposure     | Daily 03:30 UTC  | HIBP check for all active user emails    |
| refresh_watchlist            | Daily 01:00 UTC  | Sync OFAC / UN sanctions lists           |
| compute_customer_risk        | Every 4 hours    | CRR recompute for AML cases              |
| check_overdue_dsrs           | Daily 08:00 UTC  | Alert on DPDP Act statutory breaches     |
| daily_audit_summary          | Daily 23:45 UTC  | Compliance audit log summary             |
| check_cert_expiry            | Daily 09:00 UTC  | TLS cert expiry monitoring               |

---

## Compliance Coverage

| Framework                    | Coverage | Key Controls                            |
|------------------------------|----------|-----------------------------------------|
| PCI-DSS v4.0                 | ~87%     | Req 7, 8, 10, 11 — logging, access, audit |
| RBI Cyber Security Framework | ~74%     | SOC, vulnerability mgmt, data localisation |
| SWIFT CSP                    | ~65%     | Mandatory controls 1–6                  |
| GDPR / DPDP Act 2023         | ~70%     | Consent, DSR, breach notification       |
| FAPI 2.0 / Open Banking      | ~55%     | OAuth 2.1 PAR, DPoP, PKCE              |
| ISO 27001 / SOC 2 Type II    | ~80%     | A.12, A.16, A.18 — ops, incident, audit |
| PMLA 2002 / FATF             | ~75%     | Typologies, SAR, CRR, watchlist         |

---

## Environment Variables (Key)

| Variable               | Description                              |
|------------------------|------------------------------------------|
| `DATABASE_URL`         | PostgreSQL async connection string       |
| `SECRET_KEY`           | JWT signing secret (32+ chars)           |
| `SPLUNK_HEC_URL`       | Splunk HTTP Event Collector URL          |
| `SPLUNK_HEC_TOKEN`     | Splunk HEC token                         |
| `SENTINEL_WORKSPACE_ID`| Azure Sentinel workspace ID              |
| `VIRUSTOTAL_API_KEY`   | VirusTotal API key                       |
| `ABUSEIPDB_API_KEY`    | AbuseIPDB API key                        |
| `HIBP_API_KEY`         | HaveIBeenPwned Enterprise key            |
| `WAF_API_URL`          | WAF/Firewall API for IP blocking         |
| `IAM_API_URL`          | Okta/Azure AD URL for user disable       |
| `EDR_API_URL`          | CrowdStrike/Defender for host quarantine |
| `CORE_BANKING_API_URL` | Core banking API for account freeze      |

See `backend/.env.example` for the full list.

---

## Development Commands

```bash
make dev          # Start API in reload mode
make worker       # Start Celery worker
make beat         # Start Celery beat scheduler
make test         # Run pytest test suite
make lint         # Run ruff + mypy
make migrate      # Run Alembic migrations
make seed         # Seed test data
make train        # Trigger ML model training
```

---

## License
MIT — see LICENSE file.
