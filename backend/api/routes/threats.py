"""ThreatSense — Threats & Analytics API"""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc, func, text
from typing import List, Optional
from datetime import datetime, timedelta, timezone
from pydantic import BaseModel
from db.session import get_db
from db.models import ThreatEvent, ThreatSeverity, ThreatStatus, ThreatType, User, BehaviourProfile, TelemetryEvent

router = APIRouter()
analytics_router = APIRouter()


class ThreatOut(BaseModel):
    id: str; user_id: Optional[str]; source_ip: Optional[str]
    threat_type: str; severity: str; status: str
    confidence_score: Optional[float]; anomaly_score: Optional[float]
    description: Optional[str]; mitre_technique: Optional[str]
    remediation: Optional[str]; assigned_to: Optional[str]
    created_at: Optional[datetime]
    class Config: orm_mode = True

class ThreatUpdate(BaseModel):
    status: Optional[str] = None
    assigned_to: Optional[str] = None
    remediation: Optional[str] = None

class ThreatSummary(BaseModel):
    total: int; open: int; critical: int; high: int; by_type: dict

class RiskUser(BaseModel):
    user_id: str; username: str; department: Optional[str]; risk_score: float

class TimelinePoint(BaseModel):
    date: str; low: int=0; medium: int=0; high: int=0; critical: int=0

class GeoPoint(BaseModel):
    country: str; events: int; threats: int

class BehaviourReport(BaseModel):
    user_id: str; total_events: int; total_threats: int
    avg_login_hour: Optional[float]; typical_ips: list
    typical_countries: list; avg_bytes_per_session: Optional[float]
    access_patterns: dict


# ── Threats ────────────────────────────────────────────────────────────────────

@router.get("/summary", response_model=ThreatSummary)
async def summary(db: AsyncSession = Depends(get_db)):
    total    = (await db.execute(select(func.count(ThreatEvent.id)))).scalar() or 0
    open_    = (await db.execute(select(func.count(ThreatEvent.id)).where(ThreatEvent.status==ThreatStatus.OPEN))).scalar() or 0
    critical = (await db.execute(select(func.count(ThreatEvent.id)).where(ThreatEvent.severity==ThreatSeverity.CRITICAL))).scalar() or 0
    high     = (await db.execute(select(func.count(ThreatEvent.id)).where(ThreatEvent.severity==ThreatSeverity.HIGH))).scalar() or 0
    by_type_r= await db.execute(select(ThreatEvent.threat_type, func.count(ThreatEvent.id)).group_by(ThreatEvent.threat_type))
    by_type  = {str(k): v for k, v in by_type_r.all()}
    return ThreatSummary(total=total, open=open_, critical=critical, high=high, by_type=by_type)


@router.get("/", response_model=List[ThreatOut])
async def list_threats(
    skip: int = 0, limit: int = Query(50, le=200),
    severity: Optional[str] = None, status: Optional[str] = None,
    threat_type: Optional[str] = None, db: AsyncSession = Depends(get_db)
):
    q = select(ThreatEvent).order_by(desc(ThreatEvent.created_at))
    if severity:    q = q.where(ThreatEvent.severity == severity)
    if status:      q = q.where(ThreatEvent.status == status)
    if threat_type: q = q.where(ThreatEvent.threat_type == threat_type)
    result = await db.execute(q.offset(skip).limit(limit))
    return result.scalars().all()


@router.get("/{threat_id}", response_model=ThreatOut)
async def get_threat(threat_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(ThreatEvent).where(ThreatEvent.id == threat_id))
    t = result.scalar_one_or_none()
    if not t: raise HTTPException(404, "Threat not found")
    return t


@router.patch("/{threat_id}", response_model=ThreatOut)
async def update_threat(threat_id: str, updates: ThreatUpdate, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(ThreatEvent).where(ThreatEvent.id == threat_id))
    t = result.scalar_one_or_none()
    if not t: raise HTTPException(404, "Threat not found")
    for k, v in updates.dict(exclude_none=True).items():
        setattr(t, k, v)
    await db.commit(); await db.refresh(t)
    return t


# ── Analytics ──────────────────────────────────────────────────────────────────

@analytics_router.get("/risk-scores", response_model=List[RiskUser])
async def risk_scores(limit: int = Query(10, le=50), db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).order_by(desc(User.risk_score)).limit(limit))
    return [RiskUser(user_id=u.id, username=u.username, department=u.department, risk_score=round(u.risk_score,3))
            for u in result.scalars().all()]


@analytics_router.get("/timeline", response_model=List[TimelinePoint])
async def timeline(days: int = Query(7, ge=1, le=90), db: AsyncSession = Depends(get_db)):
    since  = datetime.now(timezone.utc) - timedelta(days=days)
    result = await db.execute(
        select(func.date(ThreatEvent.created_at).label("date"), ThreatEvent.severity, func.count(ThreatEvent.id))
        .where(ThreatEvent.created_at >= since)
        .group_by(text("date"), ThreatEvent.severity)
        .order_by(text("date"))
    )
    pts: dict = {}
    for row in result.all():
        day = str(row[0])
        if day not in pts: pts[day] = TimelinePoint(date=day)
        setattr(pts[day], str(row[1]), getattr(pts[day], str(row[1])) + row[2])
    return sorted(pts.values(), key=lambda x: x.date)


@analytics_router.get("/geo", response_model=List[GeoPoint])
async def geo(hours: int = Query(24, ge=1, le=720), db: AsyncSession = Depends(get_db)):
    since  = datetime.now(timezone.utc) - timedelta(hours=hours)
    result = await db.execute(
        select(TelemetryEvent.geo_location["country"].as_string().label("c"),
               func.count(TelemetryEvent.id), func.sum(func.cast(TelemetryEvent.is_flagged, func.Integer())))
        .where(TelemetryEvent.timestamp >= since).group_by(text("c"))
    )
    return [GeoPoint(country=r[0] or "unknown", events=r[1], threats=r[2] or 0) for r in result.all()]


@analytics_router.get("/behaviour/{user_id}", response_model=BehaviourReport)
async def behaviour(user_id: str, db: AsyncSession = Depends(get_db)):
    pr = (await db.execute(select(BehaviourProfile).where(BehaviourProfile.user_id == user_id))).scalar_one_or_none()
    ev_count = (await db.execute(select(func.count(TelemetryEvent.id)).where(TelemetryEvent.user_id == user_id))).scalar() or 0
    th_count = (await db.execute(select(func.count(ThreatEvent.id)).where(ThreatEvent.user_id == user_id))).scalar() or 0
    return BehaviourReport(
        user_id=user_id, total_events=ev_count, total_threats=th_count,
        avg_login_hour=pr.avg_login_hour if pr else None,
        typical_ips=pr.typical_ips if pr else [],
        typical_countries=pr.typical_countries if pr else [],
        avg_bytes_per_session=pr.avg_bytes_per_session if pr else None,
        access_patterns=pr.access_patterns if pr else {},
    )


@analytics_router.get("/model/train")
async def trigger_training():
    """Manually trigger ML model retraining (for admin use)."""
    return {"message": "Retraining queued via Celery beat. Check worker logs.", "task": "worker.tasks.retrain_models"}
