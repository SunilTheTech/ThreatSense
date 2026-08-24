"""
ThreatSense — Core ORM Models
Users, TelemetryEvents, BehaviourProfiles, ThreatEvents, AlertRules
"""
from sqlalchemy import (
    Column, String, Integer, Float, Boolean,
    DateTime, ForeignKey, Text, JSON, Enum as SAEnum
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from db.session import Base
import enum, uuid


def uid(): return str(uuid.uuid4())


class ThreatSeverity(str, enum.Enum):
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"


class ThreatStatus(str, enum.Enum):
    OPEN          = "open"
    INVESTIGATING = "investigating"
    RESOLVED      = "resolved"
    FALSE_POSITIVE= "false_positive"


class ThreatType(str, enum.Enum):
    BRUTE_FORCE          = "brute_force"
    DATA_EXFILTRATION    = "data_exfiltration"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LATERAL_MOVEMENT     = "lateral_movement"
    ANOMALOUS_BEHAVIOUR  = "anomalous_behaviour"
    MALWARE              = "malware"
    INSIDER_THREAT       = "insider_threat"
    DDOS                 = "ddos"


class User(Base):
    __tablename__ = "users"

    id               = Column(String, primary_key=True, default=uid)
    username         = Column(String(128), unique=True, nullable=False, index=True)
    email            = Column(String(255), unique=True, nullable=False, index=True)
    hashed_password  = Column(String(255), nullable=False)
    full_name        = Column(String(255))
    department       = Column(String(128))
    role             = Column(String(64), default="analyst")
    is_active        = Column(Boolean, default=True)
    risk_score       = Column(Float, default=0.0)
    created_at       = Column(DateTime(timezone=True), server_default=func.now())
    updated_at       = Column(DateTime(timezone=True), onupdate=func.now())

    behaviour_profiles = relationship("BehaviourProfile", back_populates="user")
    threats            = relationship("ThreatEvent", back_populates="user")


class TelemetryEvent(Base):
    __tablename__ = "telemetry_events"

    id              = Column(String, primary_key=True, default=uid)
    source_ip       = Column(String(45), index=True)
    destination_ip  = Column(String(45))
    user_id         = Column(String, ForeignKey("users.id"), nullable=True, index=True)
    hostname        = Column(String(255))
    event_type      = Column(String(64), index=True)
    severity        = Column(String(16))
    payload         = Column(JSON)
    geo_location    = Column(JSON)
    user_agent      = Column(String(512))
    process_name    = Column(String(255))
    bytes_sent      = Column(Integer, default=0)
    bytes_received  = Column(Integer, default=0)
    anomaly_score   = Column(Float, default=0.0)
    is_flagged      = Column(Boolean, default=False)
    timestamp       = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    user = relationship("User")


class BehaviourProfile(Base):
    __tablename__ = "behaviour_profiles"

    id                    = Column(String, primary_key=True, default=uid)
    user_id               = Column(String, ForeignKey("users.id"), unique=True)
    avg_login_hour        = Column(Float)
    typical_ips           = Column(JSON)
    typical_countries     = Column(JSON)
    avg_daily_events      = Column(Float)
    avg_bytes_per_session = Column(Float)
    common_processes      = Column(JSON)
    access_patterns       = Column(JSON)
    last_updated          = Column(DateTime(timezone=True), onupdate=func.now())
    created_at            = Column(DateTime(timezone=True), server_default=func.now())

    user = relationship("User", back_populates="behaviour_profiles")


class ThreatEvent(Base):
    __tablename__ = "threat_events"

    id               = Column(String, primary_key=True, default=uid)
    user_id          = Column(String, ForeignKey("users.id"), nullable=True, index=True)
    source_ip        = Column(String(45))
    threat_type      = Column(SAEnum(ThreatType), index=True)
    severity         = Column(SAEnum(ThreatSeverity), index=True)
    status           = Column(SAEnum(ThreatStatus), default=ThreatStatus.OPEN, index=True)
    confidence_score = Column(Float)
    anomaly_score    = Column(Float)
    description      = Column(Text)
    raw_evidence     = Column(JSON)
    ml_features      = Column(JSON)
    mitre_technique  = Column(String(32))
    remediation      = Column(Text)
    assigned_to      = Column(String(255))
    resolved_at      = Column(DateTime(timezone=True))
    created_at       = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    user = relationship("User", back_populates="threats")


class AlertRule(Base):
    __tablename__ = "alert_rules"

    id            = Column(String, primary_key=True, default=uid)
    name          = Column(String(255), nullable=False)
    description   = Column(Text)
    condition     = Column(JSON)
    severity      = Column(SAEnum(ThreatSeverity))
    is_active     = Column(Boolean, default=True)
    notify_email  = Column(JSON)
    notify_slack  = Column(String(512))
    trigger_count = Column(Integer, default=0)
    created_by    = Column(String(255))
    created_at    = Column(DateTime(timezone=True), server_default=func.now())
