"""
ThreatSense — Threat Service
Creates ThreatEvent records from ML predictions, updates risk scores,
dispatches to SIEM, and triggers incident response.
"""
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from db.models import ThreatEvent, ThreatSeverity, ThreatStatus, ThreatType, User
from ml.engine import ThreatPrediction, TelemetryFeatures
from db.models import TelemetryEvent
import logging

logger = logging.getLogger("threatsense.threat_service")

REMEDIATION = {
    "brute_force":
        "1. Lock account after 5 failures.\n2. Enable MFA immediately.\n3. Block source IP.\n4. Reset credentials.",
    "data_exfiltration":
        "1. Revoke network access.\n2. Preserve egress logs.\n3. Block destination IPs.\n4. Initiate DLP review.",
    "privilege_escalation":
        "1. Revert privilege changes.\n2. Audit elevated actions.\n3. Tighten IAM policies.\n4. Isolate host.",
    "lateral_movement":
        "1. Isolate affected endpoints.\n2. Rotate credentials.\n3. Audit cross-system auth.\n4. Review segmentation.",
    "anomalous_behaviour":
        "1. Contact user to verify.\n2. Restrict access pending review.\n3. Force MFA re-auth.\n4. Monitor 24h.",
    "malware":
        "1. Isolate endpoint immediately.\n2. Run EDR scan.\n3. Wipe and re-image if confirmed.\n4. Scan lateral hosts.",
    "insider_threat":
        "1. Preserve evidence quietly.\n2. Engage HR and legal.\n3. Scope data accessed.\n4. Coordinate with management.",
    "ddos":
        "1. Enable rate limiting and geo-blocking.\n2. Engage scrubbing service.\n3. Scale or enable CDN.\n4. Null-route botnet ranges.",
}

DESCRIPTION = {
    "brute_force":          "Multiple failed login attempts from {ip}. {n} failures in last hour.",
    "data_exfiltration":    "Unusual data transfer: {bytes:,.0f} bytes sent from {ip}.",
    "privilege_escalation": "Unexpected privilege change detected for user account.",
    "lateral_movement":     "User authenticated to {n} distinct hosts within a short period.",
    "anomalous_behaviour":  "Behaviour deviates from baseline (anomaly score: {score:.2f}).",
    "malware":              "Suspicious process execution detected: {process}.",
    "insider_threat":       "Sensitive resource access outside normal patterns and hours.",
    "ddos":                 "High event volume from {ip} consistent with denial-of-service.",
}


class ThreatService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def create_from_prediction(
        self, event: TelemetryEvent, pred: ThreatPrediction, features: TelemetryFeatures
    ) -> ThreatEvent:
        desc_tmpl = DESCRIPTION.get(pred.threat_type, "Threat detected (score: {score:.2f}).")
        description = desc_tmpl.format(
            ip=event.source_ip or "unknown",
            n=features.failed_logins_1h or features.distinct_ips_1h,
            bytes=features.bytes_sent, score=pred.anomaly_score,
            process=event.process_name or "unknown",
        )
        try:
            tt = ThreatType(pred.threat_type)
        except ValueError:
            tt = ThreatType.ANOMALOUS_BEHAVIOUR

        threat = ThreatEvent(
            user_id=event.user_id, source_ip=event.source_ip,
            threat_type=tt, severity=ThreatSeverity(pred.severity),
            status=ThreatStatus.OPEN, confidence_score=pred.confidence,
            anomaly_score=pred.anomaly_score, description=description,
            raw_evidence={"event_id": event.id, "payload": event.payload},
            ml_features=pred.explanation, mitre_technique=pred.mitre_technique,
            remediation=REMEDIATION.get(pred.threat_type, ""),
        )
        self.db.add(threat)

        if event.user_id:
            await self._update_risk(event.user_id, pred.anomaly_score)

        await self.db.commit()

        # Dispatch to SIEM asynchronously
        try:
            from modules.siem.engine import get_siem_router
            router = get_siem_router()
            if router.connectors:
                await router.dispatch_threat(threat)
        except Exception as e:
            logger.warning(f"SIEM dispatch failed (non-fatal): {e}")

        # Auto-create incident for high/critical threats
        if pred.severity in ("high", "critical"):
            try:
                from modules.incident.engine import IncidentManager, ContainmentEngine, PlaybookEngine
                from core.config import settings
                containment = ContainmentEngine({
                    "waf_api_url": settings.WAF_API_URL, "waf_api_key": settings.WAF_API_KEY,
                    "iam_api_url": settings.IAM_API_URL, "iam_api_key": settings.IAM_API_KEY,
                    "edr_api_url": settings.EDR_API_URL, "edr_api_key": settings.EDR_API_KEY,
                })
                playbook = PlaybookEngine(containment, settings.XSOAR_WEBHOOK_URL)
                manager  = IncidentManager(containment, playbook)
                await manager.create_from_threat(threat, self.db)
            except Exception as e:
                logger.warning(f"Auto-incident creation failed (non-fatal): {e}")

        logger.warning(
            f"[THREAT] {tt.value.upper()} | {pred.severity} | "
            f"user={event.user_id} ip={event.source_ip} conf={pred.confidence:.2f}"
        )
        return threat

    async def _update_risk(self, user_id: str, new_score: float):
        r = await self.db.execute(select(User).where(User.id == user_id))
        user = r.scalar_one_or_none()
        if user:
            user.risk_score = 0.3 * new_score + 0.7 * (user.risk_score or 0.0)
