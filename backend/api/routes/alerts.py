"""ThreatSense — Alert Rules API"""
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from db.session import get_db
from db.models import AlertRule
from typing import List
from pydantic import BaseModel
from typing import Optional, Dict

router = APIRouter()

class AlertRuleIn(BaseModel):
    name: str; description: Optional[str]; condition: Dict
    severity: str; notify_email: Optional[List[str]] = []; is_active: bool = True

class AlertRuleOut(AlertRuleIn):
    id: str; trigger_count: int
    class Config: orm_mode = True

@router.get("/", response_model=List[AlertRuleOut])
async def list_rules(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(AlertRule))
    return result.scalars().all()

@router.post("/", response_model=AlertRuleOut, status_code=201)
async def create_rule(body: AlertRuleIn, db: AsyncSession = Depends(get_db)):
    rule = AlertRule(**body.dict())
    db.add(rule); await db.commit(); await db.refresh(rule)
    return rule
