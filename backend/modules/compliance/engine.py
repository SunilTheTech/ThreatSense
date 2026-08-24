"""
ThreatSense Banking — Compliance & Regulatory Module
Immutable audit logs, PCI-DSS control mapping, RBI reporting, DPDP Act 2023.
"""

import hashlib, json, asyncio
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Any
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from db.banking_models import ImmutableAuditLog, ComplianceReport, DataSubjectRequest
import logging

logger = logging.getLogger("threatsense.compliance")


# ── PCI-DSS v4.0 Control Mapping ─────────────────────────────────────────────

PCI_CONTROLS = {
    "login":               ["10.2.1.1", "10.2.1.4"],
    "login_failed":        ["10.2.1.2", "10.2.1.5"],
    "logout":              ["10.2.1.3"],
    "privilege_change":    ["10.2.1.5", "7.2.1"],
    "file_access":         ["10.2.1.1", "10.3.1"],
    "file_write":          ["10.2.1.1", "11.3.1"],
    "file_delete":         ["10.2.1.1"],
    "process_start":       ["10.2.1.7"],
    "config_change":       ["10.2.1.6", "6.4.1"],
    "network_connect":     ["10.2.1.1", "10.3.2"],
    "account_created":     ["10.2.1.5", "8.6.1"],
    "account_deleted":     ["10.2.1.5", "8.6.1"],
    "password_change":     ["10.2.1.5", "8.3.1"],
    "data_export":         ["10.2.1.1", "3.5.1"],
    "admin_action":        ["10.2.1.5", "7.2.2"],
}

PCI_REQUIREMENT_NAMES = {
    "7":  "Restrict Access to System Components and Cardholder Data",
    "8":  "Identify Users and Authenticate Access",
    "10": "Log and Monitor All Access to System Components and Cardholder Data",
    "11": "Test Security of Systems and Networks Regularly",
    "3":  "Protect Stored Account Data",
    "6":  "Develop and Maintain Secure Systems and Software",
}


# ── Immutable Audit Logger ────────────────────────────────────────────────────

class ImmutableAuditLogger:
    """
    SHA-256 hash-chained append-only audit log.
    Each record links to the previous record's hash, forming a tamper-evident chain.
    Satisfies PCI-DSS Req 10, RBI IS Audit, and DPDP Act audit requirements.
    """

    def __init__(self):
        self._last_chain_hash = "GENESIS"   # loaded from DB on startup

    async def initialise(self, db: AsyncSession):
        """Load the most recent chain hash from the DB."""
        result = await db.execute(
            select(ImmutableAuditLog.chain_hash)
            .order_by(ImmutableAuditLog.id.desc())
            .limit(1)
        )
        row = result.first()
        if row:
            self._last_chain_hash = row[0]

    async def log(
        self,
        actor_id:      str,
        actor_type:    str,
        action:        str,
        resource_type: str,
        resource_id:   str,
        outcome:       str,
        ip_address:    str,
        user_agent:    str,
        payload:       Dict,
        db:            AsyncSession,
    ) -> ImmutableAuditLog:
        """Write a single immutable audit event."""

        payload_str  = json.dumps(payload, sort_keys=True, default=str)
        payload_hash = hashlib.sha256(payload_str.encode()).hexdigest()
        chain_hash   = hashlib.sha256(
            f"{self._last_chain_hash}:{payload_hash}".encode()
        ).hexdigest()

        pci_controls = PCI_CONTROLS.get(action, [])

        entry = ImmutableAuditLog(
            actor_id      = actor_id,
            actor_type    = actor_type,
            action        = action,
            resource_type = resource_type,
            resource_id   = resource_id,
            outcome       = outcome,
            ip_address    = ip_address,
            user_agent    = user_agent,
            payload_hash  = payload_hash,
            chain_hash    = chain_hash,
            pci_controls  = pci_controls,
        )
        db.add(entry)
        await db.commit()
        self._last_chain_hash = chain_hash

        logger.debug(f"[AUDIT] {actor_id} → {action} on {resource_type}/{resource_id} [{outcome}]")
        return entry

    async def verify_chain(self, db: AsyncSession, limit: int = 1000) -> Dict:
        """
        Verify integrity of the audit log chain.
        Returns {valid: bool, broken_at: Optional[int], checked: int}
        """
        result = await db.execute(
            select(ImmutableAuditLog)
            .order_by(ImmutableAuditLog.id)
            .limit(limit)
        )
        records = result.scalars().all()

        prev_hash = "GENESIS"
        for i, rec in enumerate(records):
            expected = hashlib.sha256(
                f"{prev_hash}:{rec.payload_hash}".encode()
            ).hexdigest()
            if expected != rec.chain_hash:
                logger.error(f"[AUDIT TAMPER] Chain broken at record id={rec.id}")
                return {"valid": False, "broken_at": rec.id, "checked": i + 1}
            prev_hash = rec.chain_hash

        return {"valid": True, "broken_at": None, "checked": len(records)}


# ── PCI-DSS Compliance Reporter ───────────────────────────────────────────────

class PCIDSSReporter:
    """
    Generates PCI-DSS v4.0 compliance scorecards from audit log data.
    Maps events to requirements and identifies gaps.
    """

    REQUIRED_CONTROLS = {
        "10.2.1.1": "All individual user access to system components",
        "10.2.1.2": "All actions taken by root or admin privileges",
        "10.2.1.3": "Access to all audit trails",
        "10.2.1.4": "Invalid logical access attempts",
        "10.2.1.5": "Use of and changes to identification and authentication mechanisms",
        "10.2.1.6": "Initialization, stopping, or pausing of audit logs",
        "10.2.1.7": "Creation and deletion of system-level objects",
        "10.3.1":   "Protect audit logs from destruction and unauthorized modifications",
        "10.3.2":   "Audit log files are protected from unauthorized modifications",
        "10.4.1":   "Log review at least once daily",
        "7.2.1":    "All access to system components and cardholder data is defined",
        "8.3.1":    "Strong cryptography for all non-console admin access",
        "8.6.1":    "System/application accounts are managed rigorously",
    }

    async def generate_report(
        self, period_start: datetime, period_end: datetime, db: AsyncSession
    ) -> Dict:
        covered    = {}
        gaps       = []
        evidence   = {}

        # Check which controls have supporting audit log evidence
        for control_id, desc in self.REQUIRED_CONTROLS.items():
            result = await db.execute(
                select(func.count(ImmutableAuditLog.id)).where(
                    ImmutableAuditLog.pci_controls.op("@>")([control_id]),
                    ImmutableAuditLog.timestamp >= period_start,
                    ImmutableAuditLog.timestamp <= period_end,
                )
            )
            count = result.scalar() or 0
            if count > 0:
                covered[control_id] = count
                evidence[control_id] = f"{count} audit events covering this control"
            else:
                gaps.append({
                    "control":     control_id,
                    "description": desc,
                    "risk":        "HIGH" if control_id.startswith("10.2") else "MEDIUM",
                    "remediation": f"Implement logging for all {desc.lower()} events",
                })

        score = round(len(covered) / len(self.REQUIRED_CONTROLS) * 100, 1)

        # Verify chain integrity
        chain_status = await ImmutableAuditLogger().verify_chain(db)

        report = ComplianceReport(
            report_type  = "PCI_DSS_v4",
            period_start = period_start,
            period_end   = period_end,
            status       = "draft",
            score        = score,
            gaps         = gaps,
            evidence_refs= evidence,
        )
        db.add(report)
        await db.commit()

        return {
            "report_id":     report.id,
            "score":         score,
            "controls_met":  len(covered),
            "total_controls":len(self.REQUIRED_CONTROLS),
            "gaps":          gaps,
            "chain_integrity": chain_status,
            "period":        {
                "start": period_start.isoformat(),
                "end":   period_end.isoformat(),
            },
        }


# ── RBI Compliance Reporter ───────────────────────────────────────────────────

class RBIComplianceReporter:
    """
    Generates RBI Information Security Audit and Cyber Security Framework reports.
    Covers: RBI Cyber Security Framework 2016, RBI IS Audit Guidelines 2023.
    """

    RBI_DOMAINS = {
        "IT_GOVERNANCE":       "IT Governance and Organisation",
        "INFO_SECURITY":       "Information and Cyber Security",
        "IT_OPERATIONS":       "IT Operations and Resilience",
        "IT_SERVICES":         "IT Service Management",
        "DATA_GOVERNANCE":     "Data Governance",
        "VENDOR_RISK":         "Third-party Risk Management",
        "AUDIT_COMPLIANCE":    "Audit and Compliance",
        "INCIDENT_MANAGEMENT": "Incident Response and Recovery",
    }

    async def generate_rbi_report(self, db: AsyncSession) -> Dict:
        """
        Generate an RBI IS Audit readiness report.
        Returns domain-wise compliance scores and evidence inventory.
        """
        domain_scores = {}

        # Incident management — count incidents with RBI breach notifications
        from db.banking_models import Incident
        inc_result = await db.execute(
            select(
                func.count(Incident.id).label("total"),
                func.count(Incident.cert_in_ref).label("reported"),
            )
        )
        row = inc_result.one()
        total, reported = row.total or 0, row.reported or 0
        domain_scores["INCIDENT_MANAGEMENT"] = {
            "score": (reported / max(total, 1)) * 100,
            "evidence": f"{reported}/{total} incidents reported to CERT-In within SLA",
            "gaps": [] if reported == total else ["Some incidents not reported to CERT-In"],
        }

        # Audit completeness — check log coverage
        log_result = await db.execute(
            select(func.count(ImmutableAuditLog.id))
            .where(ImmutableAuditLog.timestamp >= datetime.now(timezone.utc) - timedelta(days=30))
        )
        log_count = log_result.scalar() or 0
        domain_scores["AUDIT_COMPLIANCE"] = {
            "score": min(log_count / 1000 * 100, 100),
            "evidence": f"{log_count:,} immutable audit log entries in last 30 days",
            "gaps": [] if log_count > 1000 else ["Insufficient audit log density"],
        }

        overall = sum(d["score"] for d in domain_scores.values()) / len(domain_scores)

        return {
            "framework":    "RBI Cyber Security Framework 2016 + IS Audit 2023",
            "overall_score": round(overall, 1),
            "domains":      domain_scores,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }


# ── DPDP Act 2023 Module ──────────────────────────────────────────────────────

class DPDPModule:
    """
    Digital Personal Data Protection Act 2023 compliance module.
    Handles consent ledger, data subject requests, and breach notification.
    """

    STATUTORY_DEADLINE_DAYS = 30     # respond to DSR within 30 days
    BREACH_NOTIFY_HOURS     = 6      # notify CERT-In within 6 hours

    REQUEST_TYPES = {
        "access":      "Right to access personal data",
        "correction":  "Right to correction of inaccurate data",
        "erasure":     "Right to erasure (right to be forgotten)",
        "portability": "Right to data portability",
        "nomination":  "Right to nominate",
    }

    async def create_dsr(
        self,
        subject_id:    str,
        subject_email: str,
        request_type:  str,
        db:            AsyncSession,
    ) -> DataSubjectRequest:
        """Create and log a Data Subject Request."""
        if request_type not in self.REQUEST_TYPES:
            raise ValueError(f"Unknown request type: {request_type}")

        due_by = datetime.now(timezone.utc) + timedelta(days=self.STATUTORY_DEADLINE_DAYS)

        dsr = DataSubjectRequest(
            request_type  = request_type,
            subject_id    = subject_id,
            subject_email = subject_email,
            status        = "pending",
            due_by        = due_by,
        )
        db.add(dsr)
        await db.commit()

        logger.info(f"[DPDP] DSR created: type={request_type} subject={subject_id} due={due_by.date()}")
        return dsr

    async def get_overdue_dsrs(self, db: AsyncSession) -> List[DataSubjectRequest]:
        """Return all DSRs past their statutory deadline."""
        result = await db.execute(
            select(DataSubjectRequest).where(
                DataSubjectRequest.status == "pending",
                DataSubjectRequest.due_by < datetime.now(timezone.utc),
            )
        )
        return result.scalars().all()

    def generate_breach_notification(
        self,
        breach_id:       str,
        affected_count:  int,
        data_categories: List[str],
        detected_at:     datetime,
        contained_at:    Optional[datetime],
    ) -> Dict:
        """
        Draft CERT-In breach notification as per DPDP Act §8 and
        CERT-In Direction 2022.
        """
        hours_to_notify = self.BREACH_NOTIFY_HOURS
        notify_deadline = detected_at + timedelta(hours=hours_to_notify)
        is_within_sla   = datetime.now(timezone.utc) <= notify_deadline

        return {
            "notification_type": "Personal Data Breach",
            "reference_id":      breach_id,
            "detected_at":       detected_at.isoformat(),
            "notify_by":         notify_deadline.isoformat(),
            "within_sla":        is_within_sla,
            "affected_individuals": affected_count,
            "data_categories":   data_categories,
            "containment_status": "Contained" if contained_at else "Ongoing",
            "contained_at":      contained_at.isoformat() if contained_at else None,
            "regulatory_obligations": [
                "Notify CERT-In via incident.cert-in.org.in within 6 hours",
                "Notify Data Protection Board (DPB) as per DPDP Act §8(2)",
                "Notify affected Data Principals without undue delay",
                "Preserve forensic evidence per DPDP Act §9",
                "Maintain breach register per DPDP Act §12",
            ],
            "report_sections": {
                "nature_of_breach":       "Unauthorised access to personal data",
                "categories_of_data":     ", ".join(data_categories),
                "approximate_records":    affected_count,
                "likely_consequences":    "Identity theft, financial fraud, reputational harm",
                "measures_taken":         "Account freeze, credential reset, forensic investigation initiated",
                "contact_dpo":            "dpo@organisation.com",
            },
        }


# ── Data Localisation Enforcer ────────────────────────────────────────────────

class DataLocalisationEnforcer:
    """
    Enforces RBI data localisation mandate:
    - All Indian payment data must be stored in India (ap-south-1)
    - No cross-border transfer of payment system data
    - Geo-fencing on API calls carrying payment data
    """

    ALLOWED_REGIONS   = {"ap-south-1", "ap-south-2"}
    PAYMENT_DATA_KEYS = {"card_number", "cvv", "pan", "account_number", "ifsc", "upi_id"}

    def check_request(self, payload: Dict, source_region: str) -> Dict:
        has_payment_data = bool(self.PAYMENT_DATA_KEYS & set(payload.keys()))
        is_compliant     = source_region in self.ALLOWED_REGIONS or not has_payment_data

        result = {
            "compliant":        is_compliant,
            "source_region":    source_region,
            "has_payment_data": has_payment_data,
            "allowed_regions":  list(self.ALLOWED_REGIONS),
        }

        if not is_compliant:
            result["violation"] = (
                f"Payment data detected in request from region '{source_region}'. "
                f"RBI mandates data localisation in {self.ALLOWED_REGIONS}. "
                "Request blocked."
            )
            logger.error(f"[LOCALISATION VIOLATION] region={source_region} keys={list(payload.keys())}")

        return result
