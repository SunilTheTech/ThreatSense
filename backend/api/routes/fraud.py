"""
ThreatSense Banking — Fraud Detection API
POST /api/v1/fraud/score         → real-time fraud score for a transaction
GET  /api/v1/fraud/events        → paginated fraud event history
GET  /api/v1/fraud/summary       → aggregated stats
POST /api/v1/fraud/confirm/{id}  → analyst confirms a fraud event
GET  /api/v1/fraud/device/{id}   → device risk profile
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from typing import List, Optional
from datetime import datetime, timezone
from pydantic import BaseModel

from db.session import get_db
from db.banking_models import FraudEvent, DeviceProfile, FraudType
from modules.fraud.engine import FraudScoringEngine, TransactionContext, get_fraud_engine

router = APIRouter()


# ── Schemas ───────────────────────────────────────────────────────────────────

class TransactionIn(BaseModel):
    transaction_id:     str
    user_id:            Optional[str]
    account_id:         str
    card_bin:           str
    card_last4:         str
    amount:             float
    currency:           str = "INR"
    merchant_id:        str
    merchant_mcc:       str = "5411"
    channel:            str = "CNP"     # CNP / CP / UPI
    ip_address:         str
    device_id:          str
    device_fingerprint: dict = {}
    geo_country:        str = "IN"
    geo_city:           str = ""
    geo_lat:            float = 0.0
    geo_lon:            float = 0.0

class FraudScoreOut(BaseModel):
    transaction_id: str
    overall_score:  float
    fraud_type:     str
    decision:       str
    rules_fired:    List[str]
    feature_scores: dict
    device_risk:    float
    geo_risk:       float
    response_ms:    int
    explanation:    str

class FraudEventOut(BaseModel):
    id: str; transaction_id: str; account_id: str
    fraud_type: str; fraud_score: float; decision: str
    amount: float; currency: str; is_confirmed: bool
    ip_address: Optional[str]; created_at: Optional[datetime]
    class Config: orm_mode = True

class FraudSummaryOut(BaseModel):
    total_events: int; confirmed_fraud: int
    total_declined: int; total_reviewed: int
    avg_fraud_score: float; by_type: dict

class DeviceProfileOut(BaseModel):
    device_id: str; is_trusted: bool; risk_score: float
    seen_count: int; first_seen: Optional[datetime]; last_seen: Optional[datetime]
    tls_fingerprint: Optional[str]; raw_signals: Optional[dict]
    class Config: orm_mode = True


# ── Routes ─────────────────────────────────────────────────────────────────────

@router.post("/score", response_model=FraudScoreOut)
async def score_transaction(
    payload: TransactionIn,
    db:      AsyncSession = Depends(get_db),
):
    """
    Real-time fraud scoring pipeline.
    Target latency: < 100ms p99.
    Returns approve / review / decline decision.
    """
    ctx = TransactionContext(
        transaction_id    = payload.transaction_id,
        user_id           = payload.user_id,
        account_id        = payload.account_id,
        card_bin          = payload.card_bin,
        card_last4        = payload.card_last4,
        amount            = payload.amount,
        currency          = payload.currency,
        merchant_id       = payload.merchant_id,
        merchant_mcc      = payload.merchant_mcc,
        channel           = payload.channel,
        ip_address        = payload.ip_address,
        device_id         = payload.device_id,
        device_fingerprint= payload.device_fingerprint,
        geo_country       = payload.geo_country,
        geo_city          = payload.geo_city,
        geo_lat           = payload.geo_lat,
        geo_lon           = payload.geo_lon,
        timestamp         = datetime.now(timezone.utc),
    )
    engine = get_fraud_engine()
    score  = await engine.score(ctx, db)
    await engine.persist(ctx, score, db)
    return FraudScoreOut(**score.__dict__)


@router.get("/events", response_model=List[FraudEventOut])
async def list_fraud_events(
    skip:        int = Query(0, ge=0),
    limit:       int = Query(50, le=500),
    decision:    Optional[str] = None,
    fraud_type:  Optional[str] = None,
    min_score:   float = Query(0.0, ge=0, le=1),
    db:          AsyncSession = Depends(get_db),
):
    q = select(FraudEvent).order_by(desc(FraudEvent.created_at))
    if decision:   q = q.where(FraudEvent.decision == decision)
    if fraud_type: q = q.where(FraudEvent.fraud_type == fraud_type)
    if min_score:  q = q.where(FraudEvent.fraud_score >= min_score)
    result = await db.execute(q.offset(skip).limit(limit))
    return result.scalars().all()


@router.get("/summary", response_model=FraudSummaryOut)
async def fraud_summary(db: AsyncSession = Depends(get_db)):
    total    = (await db.execute(select(func.count(FraudEvent.id)))).scalar() or 0
    confirmed= (await db.execute(select(func.count(FraudEvent.id)).where(FraudEvent.is_confirmed==True))).scalar() or 0
    declined = (await db.execute(select(func.count(FraudEvent.id)).where(FraudEvent.decision=="decline"))).scalar() or 0
    reviewed = (await db.execute(select(func.count(FraudEvent.id)).where(FraudEvent.decision=="review"))).scalar() or 0
    avg_score= (await db.execute(select(func.avg(FraudEvent.fraud_score)))).scalar() or 0.0

    type_result = await db.execute(
        select(FraudEvent.fraud_type, func.count(FraudEvent.id)).group_by(FraudEvent.fraud_type)
    )
    by_type = {str(t): c for t, c in type_result.all()}

    return FraudSummaryOut(
        total_events=total, confirmed_fraud=confirmed,
        total_declined=declined, total_reviewed=reviewed,
        avg_fraud_score=round(avg_score, 4), by_type=by_type,
    )


@router.post("/confirm/{event_id}", response_model=FraudEventOut)
async def confirm_fraud(event_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(FraudEvent).where(FraudEvent.id == event_id))
    event  = result.scalar_one_or_none()
    if not event:
        raise HTTPException(404, "Fraud event not found")
    event.is_confirmed = True
    await db.commit(); await db.refresh(event)
    return event


@router.get("/device/{device_id}", response_model=DeviceProfileOut)
async def get_device(device_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(DeviceProfile).where(DeviceProfile.device_id == device_id))
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(404, "Device profile not found")
    return device
