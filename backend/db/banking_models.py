"""
ThreatSense Banking — Extended ORM Models
Covers: fraud events, AML cases, compliance records, identity events,
        API abuse, threat intel, SIEM events, incident response
"""

from sqlalchemy import (
    Column, String, Integer, Float, Boolean, DateTime,
    ForeignKey, Text, JSON, Enum as SAEnum, BigInteger, Index
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from db.session import Base
import enum, uuid


def uid(): return str(uuid.uuid4())


# ── Enums ──────────────────────────────────────────────────────────────────────

class FraudType(str, enum.Enum):
    CARD_NOT_PRESENT    = "card_not_present"
    CARD_PRESENT        = "card_present"
    ACCOUNT_TAKEOVER    = "account_takeover"
    SYNTHETIC_IDENTITY  = "synthetic_identity"
    MULE_ACCOUNT        = "mule_account"
    BIN_ATTACK          = "bin_attack"
    FRIENDLY_FRAUD      = "friendly_fraud"
    APP_FRAUD           = "app_fraud"

class AMLStatus(str, enum.Enum):
    OPEN         = "open"
    UNDER_REVIEW = "under_review"
    SAR_FILED    = "sar_filed"
    CLOSED_FP    = "closed_false_positive"
    ESCALATED    = "escalated"

class RiskTier(str, enum.Enum):
    LOW    = "low"
    MEDIUM = "medium"
    HIGH   = "high"
    PEP    = "pep"           # Politically Exposed Person
    BANNED = "banned"

class IncidentStatus(str, enum.Enum):
    NEW          = "new"
    CONTAINED    = "contained"
    INVESTIGATING= "investigating"
    REMEDIATED   = "remediated"
    CLOSED       = "closed"

class ContainmentAction(str, enum.Enum):
    BLOCK_IP       = "block_ip"
    DISABLE_USER   = "disable_user"
    REVOKE_TOKENS  = "revoke_tokens"
    QUARANTINE_HOST= "quarantine_host"
    RESET_PASSWORD = "reset_password"
    FREEZE_ACCOUNT = "freeze_account"
    RATE_LIMIT     = "rate_limit"


# ── Fraud ─────────────────────────────────────────────────────────────────────

class FraudEvent(Base):
    __tablename__ = "fraud_events"

    id               = Column(String, primary_key=True, default=uid)
    transaction_id   = Column(String(128), index=True)
    user_id          = Column(String, ForeignKey("users.id"), nullable=True, index=True)
    account_id       = Column(String(128), index=True)
    card_bin         = Column(String(8))
    card_last4       = Column(String(4))
    fraud_type       = Column(SAEnum(FraudType), index=True)
    fraud_score      = Column(Float)          # 0-1
    is_confirmed     = Column(Boolean, default=False)
    amount           = Column(Float)
    currency         = Column(String(3))
    merchant_id      = Column(String(128))
    merchant_category= Column(String(64))     # MCC code
    device_id        = Column(String(256))
    device_fingerprint = Column(JSON)
    ip_address       = Column(String(45))
    geo_location     = Column(JSON)
    velocity_data    = Column(JSON)           # tx count / amount in windows
    ml_features      = Column(JSON)
    rule_triggers    = Column(JSON)           # which rules fired
    decision         = Column(String(16))     # approve/decline/review
    response_ms      = Column(Integer)        # scoring latency
    created_at       = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    __table_args__ = (
        Index("ix_fraud_created_score", "created_at", "fraud_score"),
    )


class DeviceProfile(Base):
    __tablename__ = "device_profiles"

    id               = Column(String, primary_key=True, default=uid)
    device_id        = Column(String(256), unique=True, index=True)
    user_id          = Column(String, ForeignKey("users.id"), nullable=True)
    tls_fingerprint  = Column(String(256))
    canvas_hash      = Column(String(64))
    user_agent_hash  = Column(String(64))
    screen_resolution= Column(String(32))
    timezone         = Column(String(64))
    language         = Column(String(16))
    is_trusted       = Column(Boolean, default=False)
    risk_score       = Column(Float, default=0.0)
    first_seen       = Column(DateTime(timezone=True), server_default=func.now())
    last_seen        = Column(DateTime(timezone=True), onupdate=func.now())
    seen_count       = Column(Integer, default=1)
    raw_signals      = Column(JSON)


# ── AML ───────────────────────────────────────────────────────────────────────

class Transaction(Base):
    __tablename__ = "transactions"

    id                 = Column(String, primary_key=True, default=uid)
    txn_reference      = Column(String(128), unique=True, index=True)
    sender_account     = Column(String(64), index=True)
    receiver_account   = Column(String(64), index=True)
    sender_bank_ifsc   = Column(String(16))
    receiver_bank_ifsc = Column(String(16))
    amount             = Column(Float, nullable=False)
    currency           = Column(String(3), default="INR")
    channel            = Column(String(32))    # UPI, NEFT, RTGS, IMPS, SWIFT
    purpose_code       = Column(String(8))
    narration          = Column(String(512))
    geo_location       = Column(JSON)
    device_id          = Column(String(256))
    aml_score          = Column(Float, default=0.0)
    typologies_matched = Column(JSON)          # list of matched typologies
    is_flagged         = Column(Boolean, default=False)
    is_ctr_eligible    = Column(Boolean, default=False)  # cash txn report
    created_at         = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    __table_args__ = (
        Index("ix_txn_sender_dt",   "sender_account", "created_at"),
        Index("ix_txn_receiver_dt", "receiver_account", "created_at"),
    )


class AMLCase(Base):
    __tablename__ = "aml_cases"

    id               = Column(String, primary_key=True, default=uid)
    case_number      = Column(String(32), unique=True)   # AML-2024-00001
    subject_account  = Column(String(64), index=True)
    subject_name     = Column(String(255))
    status           = Column(SAEnum(AMLStatus), default=AMLStatus.OPEN, index=True)
    typologies       = Column(JSON)             # matched FATF typologies
    total_amount     = Column(Float)
    transaction_ids  = Column(JSON)             # linked txn IDs
    sar_reference    = Column(String(64))       # FIU-IND goAML ref
    sar_filed_at     = Column(DateTime(timezone=True))
    assigned_to      = Column(String(128))
    notes            = Column(Text)
    evidence         = Column(JSON)
    created_at       = Column(DateTime(timezone=True), server_default=func.now())
    updated_at       = Column(DateTime(timezone=True), onupdate=func.now())


class WatchlistEntry(Base):
    __tablename__ = "watchlist_entries"

    id           = Column(String, primary_key=True, default=uid)
    list_source  = Column(String(32))    # OFAC, UN, EU, RBI, internal
    entity_type  = Column(String(32))    # individual, entity, vessel, aircraft
    full_name    = Column(String(512), index=True)
    aliases      = Column(JSON)
    date_of_birth= Column(String(32))
    nationality  = Column(String(64))
    identifiers  = Column(JSON)          # passport, pan, etc.
    programs     = Column(JSON)          # sanctions programs
    is_pep       = Column(Boolean, default=False)
    is_active    = Column(Boolean, default=True)
    source_url   = Column(String(512))
    listed_at    = Column(DateTime(timezone=True))
    updated_at   = Column(DateTime(timezone=True), onupdate=func.now())


class CustomerRiskRating(Base):
    __tablename__ = "customer_risk_ratings"

    id                   = Column(String, primary_key=True, default=uid)
    customer_id          = Column(String(128), unique=True, index=True)
    customer_name        = Column(String(255))
    risk_tier            = Column(SAEnum(RiskTier), default=RiskTier.LOW)
    overall_score        = Column(Float, default=0.0)
    kyc_score            = Column(Float, default=0.0)
    transaction_score    = Column(Float, default=0.0)
    geography_score      = Column(Float, default=0.0)
    behaviour_score      = Column(Float, default=0.0)
    edd_required         = Column(Boolean, default=False)  # enhanced due diligence
    edd_reason           = Column(Text)
    next_review_date     = Column(DateTime(timezone=True))
    last_reviewed_by     = Column(String(128))
    review_notes         = Column(Text)
    created_at           = Column(DateTime(timezone=True), server_default=func.now())
    updated_at           = Column(DateTime(timezone=True), onupdate=func.now())


# ── Compliance ────────────────────────────────────────────────────────────────

class ImmutableAuditLog(Base):
    """Tamper-evident, append-only audit log with SHA-256 hash chain."""
    __tablename__ = "immutable_audit_logs"

    id            = Column(BigInteger, primary_key=True, autoincrement=True)
    event_id      = Column(String, unique=True, default=uid)
    actor_id      = Column(String(128), index=True)
    actor_type    = Column(String(32))     # user, system, api_key
    action        = Column(String(128), index=True)
    resource_type = Column(String(64))
    resource_id   = Column(String(256))
    outcome       = Column(String(16))     # success, failure, partial
    ip_address    = Column(String(45))
    user_agent    = Column(String(512))
    payload_hash  = Column(String(64))     # SHA-256 of event payload
    chain_hash    = Column(String(64))     # SHA-256(prev_hash + payload_hash)
    pci_controls  = Column(JSON)           # which PCI-DSS controls this satisfies
    timestamp     = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    __table_args__ = (
        Index("ix_audit_actor_ts", "actor_id", "timestamp"),
    )


class ComplianceReport(Base):
    __tablename__ = "compliance_reports"

    id           = Column(String, primary_key=True, default=uid)
    report_type  = Column(String(64))     # PCI_DSS, RBI_IS, SWIFT_CSP, SOC2
    period_start = Column(DateTime(timezone=True))
    period_end   = Column(DateTime(timezone=True))
    status       = Column(String(32))     # draft, submitted, approved
    score        = Column(Float)          # overall compliance %
    gaps         = Column(JSON)           # list of gap items
    evidence_refs= Column(JSON)           # S3/blob paths to evidence
    submitted_to = Column(String(128))    # RBI, PCI-QSA, etc.
    submitted_at = Column(DateTime(timezone=True))
    created_by   = Column(String(128))
    created_at   = Column(DateTime(timezone=True), server_default=func.now())


class DataSubjectRequest(Base):
    """DPDP Act 2023 / GDPR data subject rights tracking."""
    __tablename__ = "data_subject_requests"

    id            = Column(String, primary_key=True, default=uid)
    request_type  = Column(String(32))    # access, correction, erasure, portability
    subject_id    = Column(String(128), index=True)
    subject_email = Column(String(255))
    status        = Column(String(32), default="pending")
    due_by        = Column(DateTime(timezone=True))    # 30-day statutory deadline
    completed_at  = Column(DateTime(timezone=True))
    response_data = Column(JSON)
    created_at    = Column(DateTime(timezone=True), server_default=func.now())


# ── Identity ──────────────────────────────────────────────────────────────────

class AuthEvent(Base):
    __tablename__ = "auth_events"

    id              = Column(String, primary_key=True, default=uid)
    user_id         = Column(String, ForeignKey("users.id"), nullable=True, index=True)
    event_type      = Column(String(32))    # login, mfa_challenge, mfa_pass, mfa_fail
    mfa_method      = Column(String(32))    # otp, totp, fido2, biometric
    risk_score      = Column(Float)
    step_up_reason  = Column(String(256))
    device_id       = Column(String(256))
    ip_address      = Column(String(45))
    geo_location    = Column(JSON)
    success         = Column(Boolean)
    failure_reason  = Column(String(256))
    session_id      = Column(String(256))
    created_at      = Column(DateTime(timezone=True), server_default=func.now(), index=True)


# ── API Security ──────────────────────────────────────────────────────────────

class APIAbuseEvent(Base):
    __tablename__ = "api_abuse_events"

    id              = Column(String, primary_key=True, default=uid)
    api_key_id      = Column(String(128), index=True)
    client_id       = Column(String(128))
    endpoint        = Column(String(512))
    method          = Column(String(8))
    abuse_type      = Column(String(64))    # rate_limit, bola, scraping, fuzzing
    abuse_score     = Column(Float)
    request_count   = Column(Integer)
    time_window_s   = Column(Integer)
    is_bot          = Column(Boolean, default=False)
    bot_confidence  = Column(Float)
    tls_fingerprint = Column(String(256))
    ip_address      = Column(String(45))
    action_taken    = Column(String(32))    # blocked, throttled, flagged
    created_at      = Column(DateTime(timezone=True), server_default=func.now(), index=True)


# ── Threat Intelligence ────────────────────────────────────────────────────────

class IOCEntry(Base):
    __tablename__ = "ioc_entries"

    id           = Column(String, primary_key=True, default=uid)
    ioc_type     = Column(String(32), index=True)  # ip, domain, hash, url, email
    value        = Column(String(512), index=True)
    source       = Column(String(64))    # CERT-In, FS-ISAC, Mandiant, internal
    tlp_level    = Column(String(8))     # WHITE, GREEN, AMBER, RED
    confidence   = Column(Float)
    severity     = Column(String(16))
    tags         = Column(JSON)
    mitre_ttps   = Column(JSON)
    first_seen   = Column(DateTime(timezone=True))
    last_seen    = Column(DateTime(timezone=True))
    expiry       = Column(DateTime(timezone=True))
    is_active    = Column(Boolean, default=True)
    hit_count    = Column(Integer, default=0)
    created_at   = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_ioc_type_value", "ioc_type", "value"),
    )


class CredentialExposure(Base):
    __tablename__ = "credential_exposures"

    id           = Column(String, primary_key=True, default=uid)
    email_hash   = Column(String(64), index=True)    # SHA-256 of email
    source       = Column(String(128))               # breach name
    breach_date  = Column(DateTime(timezone=True))
    data_classes = Column(JSON)                      # passwords, phone, etc.
    is_notified  = Column(Boolean, default=False)
    notified_at  = Column(DateTime(timezone=True))
    user_id      = Column(String, ForeignKey("users.id"), nullable=True)
    created_at   = Column(DateTime(timezone=True), server_default=func.now())


# ── Incident Response ─────────────────────────────────────────────────────────

class Incident(Base):
    __tablename__ = "incidents"

    id                = Column(String, primary_key=True, default=uid)
    incident_number   = Column(String(32), unique=True)   # INC-2024-00001
    title             = Column(String(512))
    description       = Column(Text)
    status            = Column(SAEnum(IncidentStatus), default=IncidentStatus.NEW, index=True)
    severity          = Column(String(16), index=True)
    threat_ids        = Column(JSON)                      # linked ThreatEvent IDs
    affected_systems  = Column(JSON)
    affected_users    = Column(JSON)
    containment_actions = Column(JSON)                   # list of ContainmentAction
    timeline          = Column(JSON)                     # ordered event list
    evidence_paths    = Column(JSON)                     # forensic artifact paths
    root_cause        = Column(Text)
    exec_summary      = Column(Text)                     # LLM-generated
    cert_in_ref       = Column(String(64))               # CERT-In notification ref
    rbi_ref           = Column(String(64))               # RBI breach report ref
    assigned_to       = Column(String(128))
    detected_at       = Column(DateTime(timezone=True))
    contained_at      = Column(DateTime(timezone=True))
    resolved_at       = Column(DateTime(timezone=True))
    created_at        = Column(DateTime(timezone=True), server_default=func.now())
    updated_at        = Column(DateTime(timezone=True), onupdate=func.now())


class PlaybookExecution(Base):
    __tablename__ = "playbook_executions"

    id            = Column(String, primary_key=True, default=uid)
    incident_id   = Column(String, ForeignKey("incidents.id"), index=True)
    playbook_name = Column(String(128))
    trigger       = Column(String(64))     # auto, manual
    steps_total   = Column(Integer)
    steps_done    = Column(Integer, default=0)
    status        = Column(String(32))     # running, completed, failed, aborted
    step_log      = Column(JSON)           # per-step results
    started_at    = Column(DateTime(timezone=True), server_default=func.now())
    completed_at  = Column(DateTime(timezone=True))
