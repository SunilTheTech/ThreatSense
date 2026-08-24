"""
ThreatSense v2.0 — Unified Threat Detection Platform
Combines core telemetry/ML threat detection with 8 banking/fintech security modules:
  1. Real-time Fraud Detection
  2. AML & Transaction Monitoring
  3. Compliance & Regulatory Reporting
  4. Identity & Zero Trust
  5. API Security & Bot Detection
  6. Threat Intelligence
  7. SIEM Integration (Splunk / QRadar / Sentinel)
  8. Incident Response & Forensics
"""
import time, logging
import uvicorn
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from prometheus_fastapi_instrumentator import Instrumentator

from core.config import settings
from core.events import startup_handler, shutdown_handler

# ── Original ThreatSense routes ───────────────────────────────────────────────
from api.routes.telemetry import router as telemetry_router
from api.routes.threats   import router as threats_router
from api.routes.threats   import analytics_router
from api.routes.users     import router as users_router
from api.routes.alerts    import router as alerts_router
from api.routes.fraud     import router as fraud_router

# ── Banking module routes (from banking_modules.py) ───────────────────────────
from api.routes.banking_modules import (
    aml_router, compliance_router, identity_router,
    api_security_router, threat_intel_router, siem_router, incident_router,
)

logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL, logging.INFO),
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger("threatsense")


# ── App factory ───────────────────────────────────────────────────────────────
app = FastAPI(
    title="ThreatSense v2.0",
    description=(
        "AI-powered unified threat detection platform for Banking & Fintech. "
        "Covers telemetry ingestion, ML anomaly detection, fraud scoring, AML, "
        "compliance, identity, API security, threat intelligence, SIEM integration, "
        "and automated incident response."
    ),
    version="2.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_tags=[
        {"name": "System",        "description": "Health checks and system info"},
        {"name": "Telemetry",     "description": "Ingest raw security telemetry events"},
        {"name": "Threats",       "description": "Detected threat events and case management"},
        {"name": "Analytics",     "description": "Risk scores, timelines, behaviour profiles"},
        {"name": "Users",         "description": "User accounts and authentication"},
        {"name": "Alerts",        "description": "Alert rules management"},
        {"name": "Fraud",         "description": "Real-time card and transaction fraud scoring"},
        {"name": "AML",           "description": "Anti-money laundering and transaction monitoring"},
        {"name": "Compliance",    "description": "PCI-DSS, RBI, DPDP Act reporting and audit logs"},
        {"name": "Identity",      "description": "Adaptive MFA, Zero Trust, UPI fraud monitoring"},
        {"name": "API Security",  "description": "API abuse detection, bot scoring, FAPI 2.0"},
        {"name": "Threat Intel",  "description": "IOC enrichment, credential exposure, STIX feeds"},
        {"name": "SIEM",          "description": "Splunk / QRadar / Sentinel integration"},
        {"name": "Incidents",     "description": "Incident management, playbooks, breach notifications"},
    ],
)


# ── Middleware ────────────────────────────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.ALLOWED_HOSTS)


@app.middleware("http")
async def request_timing(request: Request, call_next):
    t0 = time.perf_counter()
    response = await call_next(request)
    response.headers["X-Process-Time"] = f"{(time.perf_counter()-t0)*1000:.2f}ms"
    response.headers["X-Request-ID"]   = request.headers.get("X-Request-ID", "")
    return response


@app.middleware("http")
async def data_localisation_check(request: Request, call_next):
    """Enforce RBI data localisation — block payment data requests from non-IN regions."""
    region = request.headers.get("X-AWS-Region", "ap-south-1")
    path   = request.url.path
    sensitive_paths = ["/api/v1/aml", "/api/v1/fraud", "/api/v1/compliance"]
    if any(path.startswith(p) for p in sensitive_paths):
        if region not in settings.DATA_LOCALISATION_REGIONS:
            return JSONResponse(
                status_code=403,
                content={
                    "error": "Data localisation violation",
                    "detail": f"Region '{region}' not permitted for this endpoint per RBI mandate.",
                    "allowed_regions": settings.DATA_LOCALISATION_REGIONS,
                },
            )
    return await call_next(request)


# ── Prometheus metrics ────────────────────────────────────────────────────────
if settings.PROMETHEUS_ENABLED:
    Instrumentator().instrument(app).expose(app, endpoint="/metrics")


# ── Lifecycle ─────────────────────────────────────────────────────────────────
@app.on_event("startup")
async def on_startup():
    await startup_handler()

@app.on_event("shutdown")
async def on_shutdown():
    await shutdown_handler()


# ── Health & System ───────────────────────────────────────────────────────────
@app.get("/health", tags=["System"])
async def health():
    return {
        "status": "ok", "service": "threatsense", "version": "2.0.0",
        "modules": [
            "fraud", "aml", "compliance", "identity",
            "api_security", "threat_intel", "siem", "incident",
        ],
    }

@app.get("/api/v1/capabilities", tags=["System"])
async def capabilities():
    """Returns full capability map — useful for integration discovery."""
    return {
        "core": {
            "telemetry_ingestion": True,
            "ml_ensemble":         True,
            "behaviour_profiling": True,
            "real_time_streaming": True,
        },
        "banking_modules": {
            "fraud_detection":       True,
            "aml_monitoring":        True,
            "pci_dss_compliance":    True,
            "rbi_reporting":         True,
            "dpdp_act_2023":         True,
            "adaptive_mfa":          True,
            "zero_trust":            True,
            "upi_fraud_monitor":     True,
            "api_abuse_detection":   True,
            "bot_scoring":           True,
            "fapi_2_validation":     True,
            "ioc_enrichment":        True,
            "credential_exposure":   True,
            "stix_taxii_ingestion":  True,
            "splunk_hec":            bool(settings.SPLUNK_HEC_URL),
            "qradar":                bool(settings.QRADAR_HOST),
            "microsoft_sentinel":    bool(settings.SENTINEL_WORKSPACE_ID),
            "incident_playbooks":    True,
            "automated_containment": True,
            "cert_in_notification":  True,
            "rbi_breach_notification":True,
        },
        "compliance_frameworks": [
            "PCI-DSS v4.0", "RBI Cyber Security Framework 2016",
            "RBI IS Audit Guidelines 2023", "SWIFT CSP",
            "GDPR", "DPDP Act 2023", "ISO 27001", "SOC 2 Type II",
            "FAPI 2.0", "PMLA 2002", "FATF Recommendations",
        ],
    }


# ── Register all routers ──────────────────────────────────────────────────────

# Core ThreatSense
app.include_router(telemetry_router,  prefix="/api/v1/telemetry",  tags=["Telemetry"])
app.include_router(threats_router,    prefix="/api/v1/threats",    tags=["Threats"])
app.include_router(analytics_router,  prefix="/api/v1/analytics",  tags=["Analytics"])
app.include_router(users_router,      prefix="/api/v1/users",      tags=["Users"])
app.include_router(alerts_router,     prefix="/api/v1/alerts",     tags=["Alerts"])

# Banking Module 1 — Fraud Detection
app.include_router(fraud_router,       prefix="/api/v1/fraud",        tags=["Fraud"])

# Banking Module 2 — AML & Transaction Monitoring
app.include_router(aml_router,         prefix="/api/v1/aml",          tags=["AML"])

# Banking Module 3 — Compliance & Regulatory
app.include_router(compliance_router,  prefix="/api/v1/compliance",   tags=["Compliance"])

# Banking Module 4 — Identity & Zero Trust
app.include_router(identity_router,    prefix="/api/v1/identity",     tags=["Identity"])

# Banking Module 5 — API Security
app.include_router(api_security_router,prefix="/api/v1/api-security", tags=["API Security"])

# Banking Module 6 — Threat Intelligence
app.include_router(threat_intel_router,prefix="/api/v1/threat-intel", tags=["Threat Intel"])

# Banking Module 7 — SIEM Integration
app.include_router(siem_router,        prefix="/api/v1/siem",         tags=["SIEM"])

# Banking Module 8 — Incident Response
app.include_router(incident_router,    prefix="/api/v1/incidents",    tags=["Incidents"])


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True, workers=4)
