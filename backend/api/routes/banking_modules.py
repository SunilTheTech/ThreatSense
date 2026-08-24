"""
ThreatSense Banking — All Banking Module API Routes
AML, Compliance, Identity, API Security, Threat Intel, SIEM, Incident Response
"""

# ─────────────────────────────────────────────────────────────────────────────
# AML ROUTES
# ─────────────────────────────────────────────────────────────────────────────
from fastapi import APIRouter, Depends, HTTPException, Query, BackgroundTasks
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta, timezone
from pydantic import BaseModel

from db.session import get_db
from db.banking_models import (
    AMLCase, AMLStatus, WatchlistEntry, CustomerRiskRating,
    Transaction, Incident, IncidentStatus, PlaybookExecution,
    IOCEntry, CredentialExposure, AuthEvent, APIAbuseEvent
)

# ── AML ───────────────────────────────────────────────────────────────────────

aml_router = APIRouter()

class TransactionIn(BaseModel):
    txn_reference:      str
    sender_account:     str
    receiver_account:   str
    sender_bank_ifsc:   Optional[str]
    receiver_bank_ifsc: Optional[str]
    amount:             float
    currency:           str = "INR"
    channel:            str = "NEFT"
    narration:          Optional[str]
    party_name:         Optional[str]
    party_pan:          Optional[str]

class AMLCaseOut(BaseModel):
    id: str; case_number: Optional[str]; subject_account: str
    subject_name: Optional[str]; status: str; typologies: Optional[List[str]]
    total_amount: Optional[float]; sar_reference: Optional[str]
    created_at: Optional[datetime]
    class Config: orm_mode = True

class WatchlistHit(BaseModel):
    match_type: str; score: float; source: str
    entity: str; is_pep: bool; programs: Optional[List[str]]

class CRROut(BaseModel):
    customer_id: str; risk_tier: str; overall_score: float
    kyc_score: float; transaction_score: float; geography_score: float
    behaviour_score: float; edd_required: bool; edd_reason: Optional[str]
    next_review_date: Optional[datetime]
    class Config: orm_mode = True

@aml_router.post("/screen-transaction")
async def screen_transaction(body: TransactionIn, db: AsyncSession = Depends(get_db)):
    """Run AML typology checks and watchlist screening on a transaction."""
    from modules.aml.engine import AMLEngine
    txn = Transaction(
        txn_reference=body.txn_reference, sender_account=body.sender_account,
        receiver_account=body.receiver_account, amount=body.amount,
        currency=body.currency, channel=body.channel, narration=body.narration,
        sender_bank_ifsc=body.sender_bank_ifsc, receiver_bank_ifsc=body.receiver_bank_ifsc,
    )
    db.add(txn); await db.flush()
    engine = AMLEngine()
    party_info = {"name": body.party_name or "", "identifiers": {"pan": body.party_pan} if body.party_pan else {}}
    result = await engine.process(txn, party_info, db)
    return {"transaction_id": txn.id, "aml_score": result["aml_score"],
            "typologies": [{"id": m.typology_id, "name": m.name, "score": m.score} for m in result["typologies"]],
            "watchlist_hits": result["watchlist"], "flagged": txn.is_flagged}

@aml_router.get("/cases", response_model=List[AMLCaseOut])
async def list_aml_cases(
    skip: int = 0, limit: int = Query(50, le=200),
    status: Optional[str] = None, db: AsyncSession = Depends(get_db)
):
    q = select(AMLCase).order_by(desc(AMLCase.created_at))
    if status: q = q.where(AMLCase.status == status)
    result = await db.execute(q.offset(skip).limit(limit))
    return result.scalars().all()

@aml_router.get("/cases/{case_id}/sar")
async def generate_sar(case_id: str, db: AsyncSession = Depends(get_db)):
    """Generate SAR/STR narrative for a case."""
    result = await db.execute(select(AMLCase).where(AMLCase.id == case_id))
    case   = result.scalar_one_or_none()
    if not case: raise HTTPException(404, "Case not found")
    txn_result = await db.execute(
        select(Transaction).where(Transaction.id.in_(case.transaction_ids or []))
    )
    txns = txn_result.scalars().all()
    from modules.aml.engine import SARGenerator
    sar_text = SARGenerator().generate(case, txns)
    return {"case_id": case_id, "case_number": case.case_number, "sar_text": sar_text}

@aml_router.post("/watchlist/screen")
async def screen_name(body: Dict[str, Any], db: AsyncSession = Depends(get_db)):
    from modules.aml.engine import WatchlistScreener
    hits = await WatchlistScreener().screen(body.get("name",""), body.get("identifiers",{}), db)
    return {"name": body.get("name"), "hits": len(hits), "matches": hits}

@aml_router.get("/customer/{customer_id}/risk", response_model=CRROut)
async def customer_risk(customer_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(CustomerRiskRating).where(CustomerRiskRating.customer_id == customer_id))
    crr = result.scalar_one_or_none()
    if not crr: raise HTTPException(404, "Customer risk rating not found")
    return crr

@aml_router.post("/customer/{customer_id}/rate")
async def rate_customer(customer_id: str, body: Dict[str, Any], db: AsyncSession = Depends(get_db)):
    from modules.aml.engine import CustomerRiskRater
    crr = await CustomerRiskRater().rate(customer_id, body, db)
    return {"customer_id": customer_id, "risk_tier": crr.risk_tier, "overall_score": crr.overall_score,
            "edd_required": crr.edd_required}


# ── COMPLIANCE ─────────────────────────────────────────────────────────────────

compliance_router = APIRouter()

class AuditLogIn(BaseModel):
    actor_id: str; actor_type: str; action: str
    resource_type: str; resource_id: str; outcome: str
    ip_address: str = ""; user_agent: str = ""; payload: Dict = {}

class DSRIn(BaseModel):
    subject_id: str; subject_email: str; request_type: str

@compliance_router.post("/audit/log", status_code=201)
async def write_audit_log(body: AuditLogIn, db: AsyncSession = Depends(get_db)):
    from modules.compliance.engine import ImmutableAuditLogger
    auditor = ImmutableAuditLogger()
    await auditor.initialise(db)
    entry = await auditor.log(body.actor_id, body.actor_type, body.action,
                               body.resource_type, body.resource_id, body.outcome,
                               body.ip_address, body.user_agent, body.payload, db)
    return {"event_id": entry.event_id, "chain_hash": entry.chain_hash[-12:] + "..."}

@compliance_router.get("/audit/verify")
async def verify_audit_chain(db: AsyncSession = Depends(get_db)):
    from modules.compliance.engine import ImmutableAuditLogger
    result = await ImmutableAuditLogger().verify_chain(db)
    return result

@compliance_router.post("/reports/pci-dss")
async def pci_report(body: Dict[str, str], db: AsyncSession = Depends(get_db)):
    from modules.compliance.engine import PCIDSSReporter
    start = datetime.fromisoformat(body.get("period_start", (datetime.now(timezone.utc)-timedelta(days=90)).isoformat()))
    end   = datetime.fromisoformat(body.get("period_end", datetime.now(timezone.utc).isoformat()))
    report = await PCIDSSReporter().generate_report(start, end, db)
    return report

@compliance_router.get("/reports/rbi")
async def rbi_report(db: AsyncSession = Depends(get_db)):
    from modules.compliance.engine import RBIComplianceReporter
    return await RBIComplianceReporter().generate_rbi_report(db)

@compliance_router.post("/dpdp/dsr", status_code=201)
async def create_dsr(body: DSRIn, db: AsyncSession = Depends(get_db)):
    from modules.compliance.engine import DPDPModule
    dsr = await DPDPModule().create_dsr(body.subject_id, body.subject_email, body.request_type, db)
    return {"dsr_id": dsr.id, "due_by": dsr.due_by.isoformat(), "status": dsr.status}

@compliance_router.get("/dpdp/overdue")
async def overdue_dsrs(db: AsyncSession = Depends(get_db)):
    from modules.compliance.engine import DPDPModule
    dsrs = await DPDPModule().get_overdue_dsrs(db)
    return {"count": len(dsrs), "overdue": [{"id": d.id, "subject": d.subject_id, "due_by": d.due_by.isoformat()} for d in dsrs]}

@compliance_router.post("/data-localisation/check")
async def check_localisation(body: Dict, region: str = Query("ap-south-1")):
    from modules.compliance.engine import DataLocalisationEnforcer
    return DataLocalisationEnforcer().check_request(body, region)


# ── IDENTITY ──────────────────────────────────────────────────────────────────

identity_router = APIRouter()

class MFARequestIn(BaseModel):
    user_id: str; device_id: str; ip_address: str
    geo: Dict = {}; timestamp: Optional[datetime] = None

class ZeroTrustIn(BaseModel):
    user_id: str; endpoint: str; device_id: str; ip_address: str
    user_risk: float = 0.0; device_risk: float = 0.0; session_age_m: int = 0

@identity_router.post("/mfa/decide")
async def mfa_decision(body: MFARequestIn, db: AsyncSession = Depends(get_db)):
    from modules.identity.engine import AdaptiveMFAEngine
    ts = body.timestamp or datetime.now(timezone.utc)
    decision = await AdaptiveMFAEngine().decide(
        body.user_id, body.device_id, body.ip_address, body.geo, ts, db
    )
    return {"user_id": decision.user_id, "mfa_required": decision.required,
            "method": decision.method, "reason": decision.step_up_reason,
            "risk_score": decision.risk_score, "session_ttl_min": decision.session_ttl_min}

@identity_router.post("/zero-trust/evaluate")
async def zero_trust_evaluate(body: ZeroTrustIn, db: AsyncSession = Depends(get_db)):
    from modules.identity.engine import ZeroTrustEvaluator
    verdict = await ZeroTrustEvaluator().evaluate(
        body.user_id, body.endpoint, body.device_id, body.ip_address,
        body.user_risk, body.device_risk, body.session_age_m, db
    )
    return {"allowed": verdict.allowed, "trust_score": verdict.trust_score,
            "reason": verdict.reason, "require_mfa": verdict.require_mfa, "audit_ref": verdict.audit_ref}

@identity_router.post("/upi/check-sim-swap")
async def check_sim_swap(body: Dict[str, str], db: AsyncSession = Depends(get_db)):
    from modules.identity.engine import UPIFraudMonitor
    return await UPIFraudMonitor().check_sim_swap(body.get("mobile",""), body.get("device_id",""), db)

@identity_router.post("/upi/check-vpa-enumeration")
async def check_vpa_enum(body: Dict, db: AsyncSession = Depends(get_db)):
    from modules.identity.engine import UPIFraudMonitor
    return await UPIFraudMonitor().check_vpa_enumeration(body.get("source_device",""), body.get("vpa_lookups",0), db)


# ── API SECURITY ──────────────────────────────────────────────────────────────

api_security_router = APIRouter()

class APICheckIn(BaseModel):
    api_key_id: str = ""; client_id: str = ""; endpoint: str
    method: str = "GET"; headers: Dict = {}; params: Dict = {}
    body: Optional[Dict] = None; ip_address: str

@api_security_router.post("/check")
async def check_api_request(body: APICheckIn, db: AsyncSession = Depends(get_db)):
    from modules.api_security.engine import APIAbuseDetector
    result = await APIAbuseDetector().evaluate(
        body.api_key_id, body.client_id, body.endpoint, body.method,
        body.headers, body.params, body.body, body.ip_address, db
    )
    return {"is_abuse": result.is_abuse, "abuse_type": result.abuse_type,
            "score": result.abuse_score, "action": result.action,
            "reason": result.reason, "request_id": result.request_id}

@api_security_router.post("/bot-score")
async def bot_score(signals: Dict[str, Any]):
    from modules.api_security.engine import BotDetector
    result = await BotDetector().score(signals)
    return {"is_bot": result.is_bot, "confidence": result.confidence,
            "category": result.category, "signals": result.signals}

@api_security_router.post("/fapi/validate")
async def validate_fapi(body: Dict[str, Any]):
    from modules.api_security.engine import FAPIValidator
    return FAPIValidator().validate_request(body.get("headers",{}), body.get("method","GET"), body.get("endpoint",""))

@api_security_router.post("/cert/check")
async def check_cert(cert_info: Dict[str, Any]):
    from modules.api_security.engine import CertificateMonitor
    return CertificateMonitor().evaluate_cert(cert_info)

@api_security_router.get("/abuse-events")
async def abuse_events(skip: int = 0, limit: int = 50, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(APIAbuseEvent).order_by(desc(APIAbuseEvent.created_at)).offset(skip).limit(limit))
    events = result.scalars().all()
    return [{"id": e.id, "endpoint": e.endpoint, "abuse_type": e.abuse_type,
             "score": e.abuse_score, "action": e.action_taken, "ip": e.ip_address,
             "created_at": e.created_at} for e in events]


# ── THREAT INTEL ──────────────────────────────────────────────────────────────

threat_intel_router = APIRouter()

class IOCIn(BaseModel):
    value: str; ioc_type: str

class FeedIn(BaseModel):
    source_name: str; iocs: List[Dict]

@threat_intel_router.post("/enrich")
async def enrich_ioc(body: IOCIn, db: AsyncSession = Depends(get_db)):
    from modules.threat_intel.engine import ThreatIntelEngine
    from core.config import settings
    engine = ThreatIntelEngine(
        virustotal_key=getattr(settings, "VIRUSTOTAL_API_KEY", None),
        abuseipdb_key =getattr(settings, "ABUSEIPDB_API_KEY", None),
        shodan_key    =getattr(settings, "SHODAN_API_KEY", None),
    )
    result = await engine.enrich(body.value, body.ioc_type, db)
    return {"ioc": body.value, "type": body.ioc_type, "is_malicious": result.is_malicious,
            "confidence": result.confidence, "sources_hit": result.sources_hit,
            "threat_types": result.threat_types, "geo": result.geo_info,
            "tags": result.tags, "mitre_ttps": result.mitre_ttps}

@threat_intel_router.post("/feeds/ingest")
async def ingest_feed(body: FeedIn, db: AsyncSession = Depends(get_db)):
    from modules.threat_intel.engine import ThreatIntelEngine
    engine = ThreatIntelEngine()
    result = await engine.ingest_feed(body.source_name, body.iocs, db)
    return result

@threat_intel_router.get("/iocs")
async def list_iocs(
    ioc_type: Optional[str] = None, active_only: bool = True,
    skip: int = 0, limit: int = 100, db: AsyncSession = Depends(get_db)
):
    q = select(IOCEntry).order_by(desc(IOCEntry.created_at))
    if ioc_type:    q = q.where(IOCEntry.ioc_type == ioc_type)
    if active_only: q = q.where(IOCEntry.is_active == True)
    result = await db.execute(q.offset(skip).limit(limit))
    iocs   = result.scalars().all()
    return [{"id": i.id, "type": i.ioc_type, "value": i.value, "source": i.source,
             "severity": i.severity, "confidence": i.confidence, "hit_count": i.hit_count,
             "expiry": i.expiry, "tags": i.tags} for i in iocs]

@threat_intel_router.post("/credentials/check")
async def check_credentials(body: Dict[str, str], db: AsyncSession = Depends(get_db)):
    from modules.threat_intel.engine import CredentialExposureMonitor
    from core.config import settings
    monitor = CredentialExposureMonitor(hibp_key=getattr(settings, "HIBP_API_KEY", None))
    return await monitor.check_email(body.get("email",""), body.get("user_id"), db)

@threat_intel_router.post("/credentials/bulk-check")
async def bulk_check_credentials(body: Dict[str, List[str]], db: AsyncSession = Depends(get_db)):
    from modules.threat_intel.engine import CredentialExposureMonitor
    monitor = CredentialExposureMonitor()
    return await monitor.bulk_check(body.get("emails",[]), db)


# ── SIEM ──────────────────────────────────────────────────────────────────────

siem_router = APIRouter()

class SIEMDispatchIn(BaseModel):
    threat_id: str
    targets: List[str] = ["all"]   # all / splunk / qradar / sentinel

@siem_router.post("/dispatch")
async def dispatch_to_siem(body: SIEMDispatchIn, db: AsyncSession = Depends(get_db)):
    from db.models import ThreatEvent
    from modules.siem.engine import get_siem_router, OCSFFormatter, CEFFormatter
    result = await db.execute(select(ThreatEvent).where(ThreatEvent.id == body.threat_id))
    threat = result.scalar_one_or_none()
    if not threat: raise HTTPException(404, "Threat not found")
    router_siem = get_siem_router()
    dispatch_results = await router_siem.dispatch_threat(threat)
    return {"threat_id": body.threat_id, "dispatch_results": dispatch_results}

@siem_router.get("/format/ocsf/{threat_id}")
async def ocsf_format(threat_id: str, db: AsyncSession = Depends(get_db)):
    from db.models import ThreatEvent
    from modules.siem.engine import OCSFFormatter
    result = await db.execute(select(ThreatEvent).where(ThreatEvent.id == threat_id))
    threat = result.scalar_one_or_none()
    if not threat: raise HTTPException(404, "Threat not found")
    return OCSFFormatter().format_threat(threat)

@siem_router.get("/format/cef/{threat_id}")
async def cef_format(threat_id: str, db: AsyncSession = Depends(get_db)):
    from db.models import ThreatEvent
    from modules.siem.engine import CEFFormatter
    result = await db.execute(select(ThreatEvent).where(ThreatEvent.id == threat_id))
    threat = result.scalar_one_or_none()
    if not threat: raise HTTPException(404, "Threat not found")
    return {"cef": CEFFormatter().format_threat(threat)}


# ── INCIDENT ──────────────────────────────────────────────────────────────────

incident_router = APIRouter()

class IncidentOut(BaseModel):
    id: str; incident_number: Optional[str]; title: Optional[str]
    status: str; severity: Optional[str]
    affected_users: Optional[List[str]]; affected_systems: Optional[List[str]]
    containment_actions: Optional[List[str]]
    cert_in_ref: Optional[str]; rbi_ref: Optional[str]
    detected_at: Optional[datetime]; contained_at: Optional[datetime]
    created_at: Optional[datetime]
    class Config: orm_mode = True

class ContainmentIn(BaseModel):
    action: str; target: str; reason: str = "Manual containment"

class BreachNotifyIn(BaseModel):
    incident_id: str; affected_count: int; data_categories: List[str]

@incident_router.get("/", response_model=List[IncidentOut])
async def list_incidents(
    status: Optional[str] = None, severity: Optional[str] = None,
    skip: int = 0, limit: int = 50, db: AsyncSession = Depends(get_db)
):
    q = select(Incident).order_by(desc(Incident.created_at))
    if status:   q = q.where(Incident.status == status)
    if severity: q = q.where(Incident.severity == severity)
    result = await db.execute(q.offset(skip).limit(limit))
    return result.scalars().all()

@incident_router.get("/{incident_id}", response_model=IncidentOut)
async def get_incident(incident_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    inc = result.scalar_one_or_none()
    if not inc: raise HTTPException(404, "Incident not found")
    return inc

@incident_router.post("/{incident_id}/contain")
async def manual_containment(incident_id: str, body: ContainmentIn, db: AsyncSession = Depends(get_db)):
    from modules.incident.engine import ContainmentEngine, ContainmentAction
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    inc = result.scalar_one_or_none()
    if not inc: raise HTTPException(404, "Incident not found")
    engine = ContainmentEngine()
    try:
        action_enum = ContainmentAction(body.action)
    except ValueError:
        raise HTTPException(400, f"Unknown action: {body.action}")
    containment_result = await engine.execute(action_enum, body.target, body.reason, db)
    actions = inc.containment_actions or []
    actions.append(f"{body.action}:{body.target}")
    inc.containment_actions = actions
    await db.commit()
    return {"action": containment_result.action, "target": containment_result.target,
            "success": containment_result.success, "message": containment_result.message, "ref_id": containment_result.ref_id}

@incident_router.get("/{incident_id}/summary")
async def exec_summary(incident_id: str, db: AsyncSession = Depends(get_db)):
    from db.models import ThreatEvent
    from modules.incident.engine import IncidentManager, ContainmentEngine, PlaybookEngine
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    inc = result.scalar_one_or_none()
    if not inc: raise HTTPException(404, "Incident not found")
    threat_ids = inc.threat_ids or []
    threats_result = await db.execute(select(ThreatEvent).where(ThreatEvent.id.in_(threat_ids)))
    threats = threats_result.scalars().all()
    containment  = ContainmentEngine()
    playbook     = PlaybookEngine(containment)
    manager      = IncidentManager(containment, playbook)
    summary      = manager.generate_exec_summary(inc, threats)
    return {"incident_id": incident_id, "summary": summary}

@incident_router.post("/notify/cert-in")
async def notify_cert_in(body: BreachNotifyIn, db: AsyncSession = Depends(get_db)):
    from modules.incident.engine import BreachNotifier
    result = await db.execute(select(Incident).where(Incident.id == body.incident_id))
    inc = result.scalar_one_or_none()
    if not inc: raise HTTPException(404, "Incident not found")
    return await BreachNotifier().notify_cert_in(inc, body.affected_count, body.data_categories, db)

@incident_router.post("/notify/rbi")
async def notify_rbi(body: Dict[str, str], db: AsyncSession = Depends(get_db)):
    from modules.incident.engine import BreachNotifier
    result = await db.execute(select(Incident).where(Incident.id == body.get("incident_id","")))
    inc = result.scalar_one_or_none()
    if not inc: raise HTTPException(404, "Incident not found")
    return await BreachNotifier().notify_rbi(inc, db)

@incident_router.get("/{incident_id}/playbooks")
async def list_playbook_runs(incident_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(PlaybookExecution).where(PlaybookExecution.incident_id == incident_id)
    )
    runs = result.scalars().all()
    return [{"id": r.id, "playbook": r.playbook_name, "status": r.status,
             "steps_done": r.steps_done, "steps_total": r.steps_total,
             "started_at": r.started_at} for r in runs]
