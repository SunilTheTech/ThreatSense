"""
ThreatSense — Feature Engineering Service
Converts raw TelemetryEvent + BehaviourProfile → ML feature vector.
"""
import math
from datetime import datetime, timedelta, timezone
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from db.models import TelemetryEvent, BehaviourProfile
from ml.engine import TelemetryFeatures
import logging

logger = logging.getLogger("threatsense.features")

EVENT_TYPE_MAP = {
    "login":0,"logout":1,"file_read":2,"file_write":3,"file_delete":4,
    "process_start":5,"process_stop":6,"network_connect":7,"network_disconnect":8,
    "privilege_change":9,"usb_insert":10,"usb_remove":11,"dns_query":12,"other":13,
}
PROCESS_MAP = {
    "chrome.exe":0,"firefox.exe":1,"cmd.exe":2,"powershell.exe":3,"python.exe":4,
    "svchost.exe":5,"explorer.exe":6,"ssh":7,"curl":8,"wget":9,"nc":10,"other":99,
}


def _haversine(lat1, lon1, lat2, lon2):
    R = 6371
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2-lat1), math.radians(lon2-lon1)
    a = math.sin(dp/2)**2 + math.cos(p1)*math.cos(p2)*math.sin(dl/2)**2
    return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1-a))


class FeatureEngineer:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def extract(self, event: TelemetryEvent, profile: Optional[BehaviourProfile] = None) -> TelemetryFeatures:
        ts = event.timestamp or datetime.now(timezone.utc)
        geo = event.geo_location or {}
        country = geo.get("country", "unknown")
        lat, lon = geo.get("lat", 0.0), geo.get("lon", 0.0)

        is_new_ip = is_new_country = True
        geo_distance = 0.0
        if profile:
            is_new_ip      = event.source_ip not in (profile.typical_ips or [])
            is_new_country = country not in (profile.typical_countries or [])
            home = (profile.access_patterns or {}).get("home_coords", {})
            if home and lat and lon:
                geo_distance = _haversine(home.get("lat",0), home.get("lon",0), lat, lon)

        w1h = ts - timedelta(hours=1)
        w5m = ts - timedelta(minutes=5)
        failed  = await self._count_failed_logins(event.user_id, w1h, ts)
        dist_ips= await self._distinct_ips(event.user_id, w1h, ts)
        ev5m    = await self._event_count(event.user_id, w5m, ts)

        avg_bytes = profile.avg_bytes_per_session if profile else 0.0
        total_bytes = (event.bytes_sent or 0) + (event.bytes_received or 0)
        byte_dev = ((total_bytes - avg_bytes) / (avg_bytes + 1e-9)) if avg_bytes else 0.0
        avg_h = profile.avg_login_hour if profile else 12.0
        hour_dev = min(abs(ts.hour - (avg_h or 12.0)), 24 - abs(ts.hour - (avg_h or 12.0)))

        return TelemetryFeatures(
            user_id=event.user_id or "unknown",
            hour_of_day=ts.hour, day_of_week=ts.weekday(), is_weekend=ts.weekday()>=5,
            source_ip_country=country, is_new_ip=is_new_ip, is_new_country=is_new_country,
            bytes_sent=float(event.bytes_sent or 0), bytes_received=float(event.bytes_received or 0),
            event_type_encoded=EVENT_TYPE_MAP.get(event.event_type, 13),
            process_encoded=PROCESS_MAP.get(event.process_name or "", 99),
            failed_logins_1h=failed, distinct_ips_1h=dist_ips, events_last_5m=ev5m,
            avg_bytes_baseline=avg_bytes, byte_deviation=byte_dev,
            login_hour_deviation=hour_dev, geo_distance_km=geo_distance,
        )

    async def _count_failed_logins(self, uid, since, until):
        if not uid: return 0
        r = await self.db.execute(
            select(func.count(TelemetryEvent.id)).where(
                TelemetryEvent.user_id==uid, TelemetryEvent.event_type=="login",
                TelemetryEvent.payload["status"].as_string()=="failed",
                TelemetryEvent.timestamp>=since, TelemetryEvent.timestamp<until,
            )
        )
        return r.scalar() or 0

    async def _distinct_ips(self, uid, since, until):
        if not uid: return 0
        r = await self.db.execute(
            select(func.count(func.distinct(TelemetryEvent.source_ip))).where(
                TelemetryEvent.user_id==uid, TelemetryEvent.timestamp>=since, TelemetryEvent.timestamp<until,
            )
        )
        return r.scalar() or 0

    async def _event_count(self, uid, since, until):
        if not uid: return 0
        r = await self.db.execute(
            select(func.count(TelemetryEvent.id)).where(
                TelemetryEvent.user_id==uid, TelemetryEvent.timestamp>=since, TelemetryEvent.timestamp<until,
            )
        )
        return r.scalar() or 0
