<div align="center">

<img src="https://img.shields.io/badge/version-2.0.0-6366F1?style=for-the-badge" alt="Version"/>
<img src="https://img.shields.io/badge/python-3.11-4F46E5?style=for-the-badge&logo=python&logoColor=white" alt="Python"/>
<img src="https://img.shields.io/badge/FastAPI-0.104-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI"/>
<img src="https://img.shields.io/badge/React-18-61DAFB?style=for-the-badge&logo=react&logoColor=black" alt="React"/>
<img src="https://img.shields.io/badge/license-MIT-green?style=for-the-badge" alt="License"/>

<br/><br/>

# 🛡️ ThreatSense

### AI-Powered Threat Detection & Response Platform for Banking and Fintech

*Detect threats in real time. Respond in seconds. Stay compliant automatically.*

<br/>

[**Live Demo**](#) · [**Documentation**](#) · [**Report a Bug**](../../issues) · [**Request a Feature**](../../issues)

<br/>

</div>

---

## What is ThreatSense?

ThreatSense is an open-core, AI-powered security platform built specifically for **banks, NBFCs, payment aggregators, and fintech companies**. It combines real-time machine learning anomaly detection with purpose-built modules for fraud prevention, AML compliance, identity protection, and automated incident response — all in one unified platform.

> Built for regulated financial institutions. Compliant with **PCI-DSS v4.0**, **RBI Cyber Security Framework**, **PMLA 2002 / FATF**, **DPDP Act 2023**, and **SWIFT CSP** out of the box.

---

## ✨ Key Highlights

- **< 100ms** fraud scoring on every transaction
- **10,000+ events/second** ingestion via Apache Kafka
- **8 specialised security modules** covering fraud, AML, compliance, identity, API security, threat intelligence, SIEM, and incident response
- **4-model ML ensemble** — Isolation Forest, Random Forest, Gradient Boosting, and LSTM with attention
- **15-screen React dashboard** with live threat visualisation
- **One-click PDF and CSV reports** for all compliance frameworks
- **Automated containment** — block IPs, disable users, freeze accounts, quarantine hosts

---

## 🧩 Modules

| Module | What it does |
|---|---|
| 🔍 **Core ML Engine** | Real-time anomaly detection using a 4-model ensemble with SHAP explainability and MITRE ATT&CK mapping |
| 💳 **Fraud Detection** | Card fraud scoring with velocity rules, device fingerprinting, BIN attack detection, and impossible travel checks |
| 🏦 **AML Monitoring** | FATF typology engine, OFAC/UN watchlist fuzzy screening, auto SAR/STR generation, and customer risk rating |
| 📋 **Compliance** | SHA-256 hash-chained immutable audit logs, PCI-DSS v4.0 control mapping, RBI IS Audit reports, DPDP Act DSR workflows |
| 🔐 **Identity & Zero Trust** | Adaptive MFA (4 tiers), per-request zero-trust evaluation, and UPI-specific fraud detection |
| 🔒 **API Security** | ML-based API abuse detection, probabilistic bot scoring, FAPI 2.0 validation for Account Aggregator |
| 🌐 **Threat Intelligence** | IOC enrichment via VirusTotal, AbuseIPDB, Shodan, CERT-In feeds, STIX/TAXII ingestion, HIBP credential monitoring |
| 📡 **SIEM Integration** | Native connectors for Splunk, IBM QRadar, and Microsoft Sentinel with OCSF 1.0 and CEF output formats |
| 🚨 **Incident Response** | SOAR playbooks, automated containment, digital forensics framework, CERT-In and RBI breach notifications |

---

## 🛠️ Tech Stack

**Backend** — Python 3.11 · FastAPI · PostgreSQL 15 · Redis 7 · Apache Kafka · InfluxDB · Celery · SQLAlchemy 2.0

**ML** — scikit-learn 1.3 · PyTorch 2.1 · SHAP · Isolation Forest · Random Forest · Gradient Boosting · Bi-LSTM

**Frontend** — React 18 · Vite · Tailwind CSS · Recharts · jsPDF

**Infrastructure** — Docker · Elasticsearch 8 · Prometheus · Grafana · OpenTelemetry · Alembic

---

## 🚀 Quick Start

### Prerequisites

- Docker 24+ and Docker Compose 2+
- Python 3.11+ (for local development)
- 8 GB RAM minimum

### 1. Clone and configure

```bash
git clone https://github.com/your-org/threatsense.git
cd threatsense
cp backend/.env.example backend/.env
# Edit .env — set SECRET_KEY, DB credentials, and optional API keys
```

### 2. Start all services

```bash
docker compose up --build
```

### 3. Verify

```bash
curl http://localhost:8000/health
# → {"status":"ok","service":"threatsense","version":"2.0.0"}
```

| Service | URL | Default Login |
|---|---|---|
| **Dashboard** | http://localhost:3000 | admin / admin123 |
| **API Docs** | http://localhost:8000/api/docs | — |
| **Grafana** | http://localhost:3001 | admin / admin |
| **Prometheus** | http://localhost:9090 | — |

---

## 📡 API Overview

```
POST  /api/v1/telemetry/ingest       Ingest a security event
POST  /api/v1/fraud/score            Real-time fraud scoring
POST  /api/v1/aml/screen-transaction AML typology + watchlist check
GET   /api/v1/threats/               List detected threats
GET   /api/v1/analytics/timeline     Threat trend data
POST  /api/v1/incidents/{id}/contain Execute containment action
POST  /api/v1/siem/dispatch          Push threat to configured SIEMs
GET   /api/v1/capabilities           Full capability map
```

Full interactive documentation at `/api/docs` (Swagger) and `/api/redoc`.

---

## ⚡ Integrations

ThreatSense connects to your existing security stack out of the box:

**SIEM** — Splunk Enterprise Security · IBM QRadar · Microsoft Sentinel

**EDR** — CrowdStrike Falcon · Microsoft Defender for Endpoint

**IAM** — Okta · Microsoft Entra ID (Azure AD) · HashiCorp Vault

**Threat Intel** — VirusTotal · AbuseIPDB · Shodan · HaveIBeenPwned · CERT-In · FS-ISAC

**Streaming** — Apache Kafka · REST batch (up to 500 events/call)

**Compliance** — FIU-IND goAML · CERT-In portal · RBI reporting

---

## 🗂️ Project Structure

```
threatsense/
├── backend/
│   ├── main.py              # FastAPI app — 13 routers
│   ├── core/                # Config, auth, lifecycle
│   ├── db/                  # ORM models (21 tables)
│   ├── ml/                  # ML ensemble engine
│   ├── modules/             # 8 banking security modules
│   ├── api/routes/          # All API endpoints
│   ├── services/            # Business logic layer
│   └── worker/              # 10 Celery scheduled tasks
├── frontend/
│   └── src/
│       ├── pages/           # 15 screens
│       ├── components/      # Shared UI components
│       └── utils/           # PDF + CSV export
├── alembic/                 # Database migrations
├── infra/                   # Prometheus, Grafana config
├── docker-compose.yml       # 12-service stack
└── Makefile                 # Dev shortcuts
```

---

## 📊 Compliance Coverage

| Framework | Coverage | Key Areas |
|---|---|---|
| PCI-DSS v4.0 | 87% | Logging, access control, audit |
| RBI Cyber Security Framework | 74% | SOC, vulnerability mgmt, data localisation |
| PMLA 2002 / FATF | 75% | Typologies, SAR/STR, CRR, watchlist |
| ISO 27001 / SOC 2 | 80% | Operations, incident, audit controls |
| DPDP Act 2023 | 70% | DSR workflows, consent, breach notification |
| SWIFT CSP | 65% | Mandatory controls 1–6 |

---

## 🧪 Development Commands

```bash
make dev          # Start API with hot-reload
make worker       # Start Celery worker
make beat         # Start Celery beat scheduler
make migrate      # Run database migrations
make test         # Run test suite
make lint         # Ruff + mypy checks
make health       # Check API health
make docs         # Print all service URLs
```

---

## 📄 Reporting

Every module generates downloadable reports directly from the dashboard:

- **PDF** — Branded, print-ready with summary stats and data tables
- **CSV** — Raw data export for Excel / BI tools

Available reports: Threat Summary · Fraud Analysis · AML Case Register · User Risk Scores · Security Incident Log · IOC Summary · Compliance Coverage · API Abuse Log

---

## 🤝 Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting a pull request.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Commit your changes (`git commit -m 'Add my feature'`)
4. Push to the branch (`git push origin feature/my-feature`)
5. Open a Pull Request

---

## 📬 Contact

**Sunil Bhakuni** — CTO, Webwise Technologies Pvt. Ltd.

📧 sunil.bhakuni@gmail.com · 📞 +91 7834899179 · 🌐 [thewebwise.in](https://www.thewebwise.in)

---

## 📝 License

Distributed under the MIT License. See [LICENSE](LICENSE) for more information.

---

<div align="center">

Built with ❤️ by **Webwise Technologies** · *Building tech together*

</div>
