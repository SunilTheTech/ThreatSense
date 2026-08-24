"""ThreatSense — Telemetry Ingestion API"""
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from typing import List, Optional
from datetime import datetime, timezone
from pydantic import BaseModel
import json, asyncio
from db.session import get_db
from db.models import TelemetryEvent, BehaviourProfile
from services.feature_engineering import FeatureEngineer
from services.threat_service import ThreatService
from ml.engine import get_engine

router = APIRouter()


class TelemetryIn(BaseModel):
    source_ip: str; destination_ip: Optional[str] = None
    user_id: Optional[str] = None; hostname: Optional[str] = None
    event_type: str; severity: Optional[str] = "info"
    payload: Optional[dict] = {}; geo_location: Optional[dict] = {}
    user_agent: Optional[str] = None; process_name: Optional[str] = None
    bytes_sent: Optional[int] = 0; bytes_received: Optional[int] = 0
    timestamp: Optional[datetime] = None

class TelemetryOut(TelemetryIn):
    id: str; anomaly_score: float = 0.0; is_flagged: bool = False
    class Config: orm_mode = True

class BatchIn(BaseModel):
    events: List[TelemetryIn]


@router.post("/ingest", response_model=TelemetryOut, status_code=201)
async def ingest(payload: TelemetryIn, bg: BackgroundTasks, db: AsyncSession = Depends(get_db)):
    data = payload.dict(exclude_none=True)
    data.setdefault("timestamp", datetime.now(timezone.utc))
    event = TelemetryEvent(**data)
    db.add(event)
    await db.flush()
    bg.add_task(_analyse, event.id)
    await db.commit()
    await db.refresh(event)
    return event


@router.post("/batch", status_code=202)
async def batch(payload: BatchIn, bg: BackgroundTasks, db: AsyncSession = Depends(get_db)):
    if len(payload.events) > 500:
        raise HTTPException(400, "Max 500 events per batch")
    ids = []
    for ev in payload.events:
        data = ev.dict(exclude_none=True)
        data.setdefault("timestamp", datetime.now(timezone.utc))
        e = TelemetryEvent(**data)
        db.add(e)
        await db.flush()
        ids.append(e.id)
    bg.add_task(_analyse_batch, ids)
    await db.commit()
    return {"accepted": len(ids)}


@router.get("/", response_model=List[TelemetryOut])
async def list_events(
    skip: int = 0, limit: int = Query(50, le=500),
    user_id: Optional[str] = None, event_type: Optional[str] = None,
    flagged_only: bool = False, db: AsyncSession = Depends(get_db)
):
    q = select(TelemetryEvent).order_by(desc(TelemetryEvent.timestamp))
    if user_id:      q = q.where(TelemetryEvent.user_id == user_id)
    if event_type:   q = q.where(TelemetryEvent.event_type == event_type)
    if flagged_only: q = q.where(TelemetryEvent.is_flagged == True)
    result = await db.execute(q.offset(skip).limit(limit))
    return result.scalars().all()


@router.get("/stream")
async def stream(db: AsyncSession = Depends(get_db)):
    async def gen():
        last_id = None
        while True:
            q = select(TelemetryEvent).order_by(desc(TelemetryEvent.timestamp)).limit(10)
            result = await db.execute(q)
            for ev in result.scalars().all():
                if last_id != ev.id:
                    last_id = ev.id
                    yield f"data: {json.dumps({'id':ev.id,'type':ev.event_type,'ip':ev.source_ip,'score':ev.anomaly_score,'flagged':ev.is_flagged})}\n\n"
            await asyncio.sleep(2)
    return StreamingResponse(gen(), media_type="text/event-stream")


async def _analyse(event_id: str):
    from db.session import AsyncSessionLocal
    async with AsyncSessionLocal() as db:
        result = await db.execute(select(TelemetryEvent).where(TelemetryEvent.id == event_id))
        event  = result.scalar_one_or_none()
        if not event: return
        profile = None
        if event.user_id:
            pr = await db.execute(select(BehaviourProfile).where(BehaviourProfile.user_id == event.user_id))
            profile = pr.scalar_one_or_none()
        fe       = FeatureEngineer(db)
        features = await fe.extract(event, profile)
        pred     = get_engine().predict(features)
        event.anomaly_score = pred.anomaly_score
        event.is_flagged    = pred.is_threat
        await db.commit()
        if pred.is_threat:
            svc = ThreatService(db)
            await svc.create_from_prediction(event, pred, features)


async def _analyse_batch(ids: List[str]):
    for eid in ids:
        await _analyse(eid)
