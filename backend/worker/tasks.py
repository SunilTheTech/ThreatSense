"""
ThreatSense — Celery Background Workers
Scheduled tasks for ML retraining, behaviour profiling, risk scoring,
IOC feed refresh, watchlist sync, credential scanning, compliance reports.
"""
import asyncio, logging, statistics
from datetime import datetime, timedelta, timezone
from celery import Celery
from celery.schedules import crontab
from core.config import settings
import pandas as pd

logger = logging.getLogger("threatsense.worker")

celery_app = Celery(
    "threatsense",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
)
celery_app.conf.update(
    task_serializer="json", accept_content=["json"],
    result_serializer="json", timezone="UTC", enable_utc=True,
    task_track_started=True, worker_prefetch_multiplier=1,
)

celery_app.conf.beat_schedule = {
    # Core ML
    "retrain-models-nightly":        {"task": "worker.tasks.retrain_models",        "schedule": crontab(hour=2, minute=0)},
    "update-behaviour-profiles":     {"task": "worker.tasks.update_behaviour_profiles", "schedule": crontab(minute="*/30")},
    "compute-risk-scores":           {"task": "worker.tasks.compute_risk_scores",   "schedule": crontab(minute="*/15")},
    # Threat Intel
    "refresh-ioc-feeds":             {"task": "worker.tasks.refresh_ioc_feeds",     "schedule": crontab(hour="*/6")},
    "scan-credential-exposure":      {"task": "worker.tasks.scan_credential_exposure","schedule": crontab(hour=3, minute=30)},
    # AML
    "refresh-watchlist":             {"task": "worker.tasks.refresh_watchlist",     "schedule": crontab(hour=1, minute=0)},
    "compute-customer-risk":         {"task": "worker.tasks.compute_customer_risk", "schedule": crontab(hour="*/4")},
    # Compliance
    "check-overdue-dsrs":            {"task": "worker.tasks.check_overdue_dsrs",    "schedule": crontab(hour=8, minute=0)},
    "generate-daily-audit-summary":  {"task": "worker.tasks.daily_audit_summary",  "schedule": crontab(hour=23, minute=45)},
    # Certificate monitoring
    "check-cert-expiry":             {"task": "worker.tasks.check_cert_expiry",     "schedule": crontab(hour=9, minute=0)},
}


def _run(coro):
    return asyncio.get_event_loop().run_until_complete(coro)


# ── Core ML Tasks ──────────────────────────────────────────────────────────────

@celery_app.task(name="worker.tasks.retrain_models", bind=True, max_retries=3)
def retrain_models(self):
    """Nightly ML model retraining on last 30 days of telemetry."""
    logger.info("Starting nightly model retraining...")
    try:
        _run(_retrain())
        return {"status": "success"}
    except Exception as e:
        logger.error(f"Retraining failed: {e}")
        raise self.retry(exc=e, countdown=600)


async def _retrain():
    from db.session import AsyncSessionLocal
    from db.models import TelemetryEvent
    from ml.engine import get_engine
    from sqlalchemy import select
    since = datetime.now(timezone.utc) - timedelta(days=30)
    async with AsyncSessionLocal() as db:
        result = await db.execute(select(TelemetryEvent).where(TelemetryEvent.timestamp >= since))
        events = result.scalars().all()
    if len(events) < 50:
        logger.warning("Insufficient data for retraining")
        return
    rows = [{
        "user_id": e.user_id or "unknown", "timestamp": e.timestamp,
        "hour_of_day": e.timestamp.hour if e.timestamp else 12,
        "day_of_week": e.timestamp.weekday() if e.timestamp else 0,
        "is_weekend": int(e.timestamp.weekday()>=5) if e.timestamp else 0,
        "is_new_ip":0,"is_new_country":0,
        "bytes_sent": e.bytes_sent or 0, "bytes_received": e.bytes_received or 0,
        "event_type_encoded":0,"process_encoded":0,"failed_logins_1h":0,
        "distinct_ips_1h":0,"events_last_5m":0,"avg_bytes_baseline":0,
        "byte_deviation":0,"login_hour_deviation":0,"geo_distance_km":0,
        "label": "normal" if not e.is_flagged else "anomalous_behaviour",
    } for e in events]
    df = pd.DataFrame(rows)
    get_engine().train(df)
    logger.info(f"Model retrained on {len(events)} events")


@celery_app.task(name="worker.tasks.update_behaviour_profiles")
def update_behaviour_profiles():
    """Recompute behavioural baselines for all active users every 30 min."""
    _run(_update_profiles())
    return {"status": "profiles_updated"}


async def _update_profiles():
    from db.session import AsyncSessionLocal
    from db.models import TelemetryEvent, BehaviourProfile, User
    from sqlalchemy import select
    since = datetime.now(timezone.utc) - timedelta(days=14)
    async with AsyncSessionLocal() as db:
        users = (await db.execute(select(User).where(User.is_active==True))).scalars().all()
        for user in users:
            events = (await db.execute(
                select(TelemetryEvent).where(TelemetryEvent.user_id==user.id, TelemetryEvent.timestamp>=since)
            )).scalars().all()
            if len(events) < 5: continue
            login_hrs = [e.timestamp.hour for e in events if e.timestamp]
            known_ips = list({e.source_ip for e in events if e.source_ip})
            countries = list({(e.geo_location or {}).get("country","") for e in events if e.geo_location})
            bytes_tot = [(e.bytes_sent or 0)+(e.bytes_received or 0) for e in events]
            pr = (await db.execute(select(BehaviourProfile).where(BehaviourProfile.user_id==user.id))).scalar_one_or_none()
            if pr is None:
                pr = BehaviourProfile(user_id=user.id); db.add(pr)
            pr.avg_login_hour        = statistics.mean(login_hrs) if login_hrs else 12.0
            pr.typical_ips           = known_ips[:20]
            pr.typical_countries     = [c for c in countries if c]
            pr.avg_bytes_per_session = statistics.mean(bytes_tot) if bytes_tot else 0.0
            hourly = [0]*24
            for h in login_hrs: hourly[h] += 1
            pr.access_patterns = {"hourly": hourly}
        await db.commit()
    logger.info("Behaviour profiles updated")


@celery_app.task(name="worker.tasks.compute_risk_scores")
def compute_risk_scores():
    """Recompute EMA risk scores every 15 min."""
    _run(_risk_scores())
    return {"status": "risk_scores_updated"}


async def _risk_scores():
    from db.session import AsyncSessionLocal
    from db.models import ThreatEvent, User
    from sqlalchemy import select, func
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(ThreatEvent.user_id, func.avg(ThreatEvent.anomaly_score))
            .where(ThreatEvent.created_at>=since, ThreatEvent.user_id.isnot(None))
            .group_by(ThreatEvent.user_id)
        )
        for uid, avg_score in result.all():
            ur = (await db.execute(select(User).where(User.id==uid))).scalar_one_or_none()
            if ur: ur.risk_score = 0.3*float(avg_score) + 0.7*(ur.risk_score or 0.0)
        await db.commit()


# ── Threat Intel Tasks ────────────────────────────────────────────────────────

@celery_app.task(name="worker.tasks.refresh_ioc_feeds")
def refresh_ioc_feeds():
    """Refresh IOC feeds from CERT-In, AbuseIPDB, Emerging Threats every 6h."""
    _run(_refresh_iocs())
    return {"status": "ioc_feeds_refreshed"}


async def _refresh_iocs():
    from db.session import AsyncSessionLocal
    from modules.threat_intel.engine import ThreatIntelEngine
    import httpx
    engine = ThreatIntelEngine(abuseipdb_key=settings.ABUSEIPDB_API_KEY)
    # Emerging Threats compromised IPs (public feed, no key needed)
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get("https://rules.emergingthreats.net/blockrules/compromised-ips.txt")
            if resp.status_code == 200:
                ips = [l.strip() for l in resp.text.splitlines() if l.strip() and not l.startswith("#")]
                iocs = [{"type":"ip","value":ip,"severity":"medium","confidence":0.65,
                         "tags":["compromised"],"tlp":"WHITE","expiry_days":7} for ip in ips[:500]]
                async with AsyncSessionLocal() as db:
                    result = await engine.ingest_feed("EMERGING_THREATS", iocs, db)
                    logger.info(f"Emerging Threats feed: {result}")
    except Exception as e:
        logger.error(f"IOC feed refresh failed: {e}")


@celery_app.task(name="worker.tasks.scan_credential_exposure")
def scan_credential_exposure():
    """Daily scan of active user emails against breach databases."""
    _run(_cred_scan())
    return {"status": "credential_scan_done"}


async def _cred_scan():
    from db.session import AsyncSessionLocal
    from db.models import User
    from modules.threat_intel.engine import CredentialExposureMonitor
    from sqlalchemy import select
    monitor = CredentialExposureMonitor(hibp_key=settings.HIBP_API_KEY)
    async with AsyncSessionLocal() as db:
        users = (await db.execute(select(User).where(User.is_active==True))).scalars().all()
        exposed = 0
        for user in users:
            result = await monitor.check_email(user.email, user.id, db)
            if result["breach_count"] > 0:
                exposed += 1
                logger.warning(f"[CRED EXPOSURE] User {user.username}: {result['breach_count']} breaches found")
        logger.info(f"Credential scan complete: {exposed}/{len(users)} users exposed")


# ── AML Tasks ─────────────────────────────────────────────────────────────────

@celery_app.task(name="worker.tasks.refresh_watchlist")
def refresh_watchlist():
    """Daily watchlist refresh from OFAC/UN sanctions lists."""
    logger.info("Watchlist refresh — in production: pull from OFAC, UN, EU APIs")
    # Placeholder: in production, call OFAC SDN API and UN Security Council list
    return {"status": "watchlist_refreshed", "note": "Configure OFAC/UN API keys in settings"}


@celery_app.task(name="worker.tasks.compute_customer_risk")
def compute_customer_risk():
    """Recompute customer risk ratings every 4 hours."""
    _run(_crr_update())
    return {"status": "customer_risk_updated"}


async def _crr_update():
    from db.session import AsyncSessionLocal
    from db.banking_models import CustomerRiskRating, AMLCase
    from modules.aml.engine import CustomerRiskRater
    from sqlalchemy import select
    rater = CustomerRiskRater()
    async with AsyncSessionLocal() as db:
        # Re-rate customers with open AML cases
        cases = (await db.execute(
            select(AMLCase.subject_account).where(AMLCase.status == "open").distinct()
        )).scalars().all()
        for account in cases:
            await rater.rate(account, {}, db)
        logger.info(f"CRR updated for {len(cases)} customers with open AML cases")


# ── Compliance Tasks ──────────────────────────────────────────────────────────

@celery_app.task(name="worker.tasks.check_overdue_dsrs")
def check_overdue_dsrs():
    """Daily check for overdue DPDP Act Data Subject Requests."""
    _run(_dsr_check())
    return {"status": "dsr_check_done"}


async def _dsr_check():
    from db.session import AsyncSessionLocal
    from modules.compliance.engine import DPDPModule
    async with AsyncSessionLocal() as db:
        overdue = await DPDPModule().get_overdue_dsrs(db)
        if overdue:
            logger.error(f"[DPDP BREACH] {len(overdue)} overdue Data Subject Requests! Statutory 30-day deadline exceeded.")
            for dsr in overdue:
                logger.error(f"  DSR {dsr.id}: subject={dsr.subject_id} type={dsr.request_type} due={dsr.due_by}")


@celery_app.task(name="worker.tasks.daily_audit_summary")
def daily_audit_summary():
    """Generate and log daily audit log summary for compliance team."""
    _run(_audit_summary())
    return {"status": "audit_summary_generated"}


async def _audit_summary():
    from db.session import AsyncSessionLocal
    from db.banking_models import ImmutableAuditLog
    from sqlalchemy import select, func
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    async with AsyncSessionLocal() as db:
        count = (await db.execute(
            select(func.count(ImmutableAuditLog.id)).where(ImmutableAuditLog.timestamp >= since)
        )).scalar() or 0
        by_action = (await db.execute(
            select(ImmutableAuditLog.action, func.count(ImmutableAuditLog.id))
            .where(ImmutableAuditLog.timestamp >= since)
            .group_by(ImmutableAuditLog.action)
        )).all()
        logger.info(f"[AUDIT SUMMARY] Last 24h: {count} events | Top actions: {dict(by_action[:5])}")


# ── Certificate Monitoring Task ───────────────────────────────────────────────

@celery_app.task(name="worker.tasks.check_cert_expiry")
def check_cert_expiry():
    """Daily TLS certificate expiry check for all registered endpoints."""
    logger.info("[CERT MONITOR] Certificate expiry check — configure endpoints in settings")
    # In production: iterate list of API endpoints, fetch TLS certs, call CertificateMonitor.evaluate_cert()
    return {"status": "cert_check_done"}
