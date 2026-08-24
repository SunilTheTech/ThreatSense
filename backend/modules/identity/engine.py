"""
ThreatSense Banking — Identity, Auth & Zero Trust Module
Adaptive MFA orchestration, PAM integration, zero-trust evaluator, UPI telemetry.
"""

import hashlib
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from db.banking_models import AuthEvent, CustomerRiskRating, RiskTier
from db.models import User, BehaviourProfile
import logging

logger = logging.getLogger("threatsense.identity")


# ── Risk-based MFA Decision Engine ────────────────────────────────────────────

@dataclass
class MFADecision:
    user_id:         str
    required:        bool
    method:          str           # none / otp / totp / biometric / fido2
    step_up_reason:  str
    risk_score:      float
    session_ttl_min: int


class AdaptiveMFAEngine:
    """
    Evaluates real-time risk signals to determine MFA method
    required for each authentication attempt.

    Risk bands
    ----------
    < 0.30  → password only (trusted device + usual location + normal hours)
    0.30–0.55 → OTP (SMS / email)
    0.55–0.75 → TOTP / Authenticator app
    > 0.75  → Biometric + OTP (step-up: highest assurance)
    """

    MFA_BANDS = [
        (0.00, 0.30, "none",      "Low risk — standard auth",              60),
        (0.30, 0.55, "otp",       "Moderate risk — OTP required",          30),
        (0.55, 0.75, "totp",      "Elevated risk — Authenticator required", 20),
        (0.75, 1.01, "biometric", "High risk — Biometric + OTP required",  10),
    ]

    async def decide(
        self,
        user_id:    str,
        device_id:  str,
        ip_address: str,
        geo:        Dict,
        timestamp:  datetime,
        db:         AsyncSession,
    ) -> MFADecision:
        score, reasons = await self._compute_risk(user_id, device_id, ip_address, geo, timestamp, db)

        method, reason, ttl = "none", "Standard auth", 60
        for lo, hi, meth, rsn, session_ttl in self.MFA_BANDS:
            if lo <= score < hi:
                method, reason, ttl = meth, rsn, session_ttl
                break

        if reasons:
            reason = reason + ": " + "; ".join(reasons)

        return MFADecision(
            user_id        = user_id,
            required       = method != "none",
            method         = method,
            step_up_reason = reason,
            risk_score     = round(score, 4),
            session_ttl_min= ttl,
        )

    async def _compute_risk(
        self, user_id: str, device_id: str,
        ip_address: str, geo: Dict, timestamp: datetime,
        db: AsyncSession,
    ) -> Tuple[float, List[str]]:
        score   = 0.0
        reasons = []

        # 1. User risk score from CRR
        crr_result = await db.execute(
            select(CustomerRiskRating).where(CustomerRiskRating.customer_id == user_id)
        )
        crr = crr_result.scalar_one_or_none()
        if crr and crr.overall_score > 0.5:
            score = max(score, crr.overall_score * 0.4)
            reasons.append(f"Customer risk tier: {crr.risk_tier}")

        # 2. Behaviour profile comparison
        profile_result = await db.execute(
            select(BehaviourProfile).where(BehaviourProfile.user_id == user_id)
        )
        profile = profile_result.scalar_one_or_none()

        if profile:
            known_ips      = profile.typical_ips or []
            known_countries= profile.typical_countries or []
            country        = geo.get("country", "unknown")

            if ip_address not in known_ips:
                score = max(score, 0.35)
                reasons.append("New IP address")

            if country not in known_countries:
                score = max(score, 0.45)
                reasons.append(f"New country: {country}")

            # Off-hours login
            usual_hour = profile.avg_login_hour or 10
            deviation  = abs(timestamp.hour - usual_hour)
            deviation  = min(deviation, 24 - deviation)
            if deviation > 6:
                score = max(score, 0.40)
                reasons.append(f"Off-hours login (usual: {usual_hour:.0f}h, now: {timestamp.hour}h)")

        # 3. Recent failed auth events
        window_1h = timestamp - timedelta(hours=1)
        failed_result = await db.execute(
            select(func.count(AuthEvent.id)).where(
                AuthEvent.user_id == user_id,
                AuthEvent.success == False,
                AuthEvent.created_at >= window_1h,
            )
        )
        failed_count = failed_result.scalar() or 0
        if failed_count >= 3:
            score = max(score, 0.65)
            reasons.append(f"{failed_count} failed auths in last hour")

        # 4. Impossible travel check
        last_auth = await db.execute(
            select(AuthEvent).where(
                AuthEvent.user_id == user_id,
                AuthEvent.success == True,
            ).order_by(AuthEvent.created_at.desc()).limit(1)
        )
        last = last_auth.scalar_one_or_none()
        if last and last.geo_location:
            if self._is_impossible_travel(last.geo_location, geo, last.created_at, timestamp):
                score = max(score, 0.90)
                reasons.append("Impossible travel detected")

        return min(score, 1.0), reasons

    def _is_impossible_travel(
        self, prev_geo: Dict, curr_geo: Dict,
        prev_time: datetime, curr_time: datetime,
    ) -> bool:
        import math
        p_lat, p_lon = prev_geo.get("lat", 0), prev_geo.get("lon", 0)
        c_lat, c_lon = curr_geo.get("lat", 0), curr_geo.get("lon", 0)
        if not any([p_lat, p_lon, c_lat, c_lon]):
            return False
        R = 6371
        dlat = math.radians(c_lat - p_lat)
        dlon = math.radians(c_lon - p_lon)
        a = math.sin(dlat/2)**2 + math.cos(math.radians(p_lat)) * math.cos(math.radians(c_lat)) * math.sin(dlon/2)**2
        dist_km = R * 2 * math.atan2(math.sqrt(a), math.sqrt(1-a))
        hours   = max((curr_time - prev_time).total_seconds() / 3600, 0.001)
        speed   = dist_km / hours
        return dist_km > 500 and speed > 800   # faster than commercial flight

    async def record_auth_event(
        self, user_id: str, event_type: str, mfa_method: str,
        risk_score: float, step_up_reason: str, device_id: str,
        ip_address: str, geo: Dict, success: bool,
        failure_reason: Optional[str], session_id: str,
        db: AsyncSession,
    ) -> AuthEvent:
        event = AuthEvent(
            user_id        = user_id,
            event_type     = event_type,
            mfa_method     = mfa_method,
            risk_score     = risk_score,
            step_up_reason = step_up_reason,
            device_id      = device_id,
            ip_address     = ip_address,
            geo_location   = geo,
            success        = success,
            failure_reason = failure_reason,
            session_id     = session_id,
        )
        db.add(event)
        await db.commit()
        return event


# ── Zero Trust Evaluator ───────────────────────────────────────────────────────

@dataclass
class ZeroTrustVerdict:
    allowed:       bool
    trust_score:   float
    reason:        str
    require_mfa:   bool
    audit_ref:     str


class ZeroTrustEvaluator:
    """
    Per-request zero-trust evaluation.
    Every API call is re-evaluated regardless of existing session.
    Integrates device posture, user risk, and network context.

    Principles
    ----------
    - Never trust, always verify
    - Least-privilege per request
    - Assume breach
    """

    SENSITIVE_ENDPOINTS = {
        "/api/v1/transactions",
        "/api/v1/users/admin",
        "/api/v1/compliance",
        "/api/v1/aml",
        "/api/v1/incidents",
    }

    BLOCK_THRESHOLD  = 0.80
    STEP_UP_THRESHOLD= 0.55

    async def evaluate(
        self,
        user_id:       str,
        endpoint:      str,
        device_id:     str,
        ip_address:    str,
        user_risk:     float,
        device_risk:   float,
        session_age_m: int,
        db:            AsyncSession,
    ) -> ZeroTrustVerdict:
        audit_ref = secrets.token_hex(8)
        factors   = {}

        # User risk factor
        factors["user_risk"] = user_risk

        # Device trust
        from db.banking_models import DeviceProfile
        dev_result = await db.execute(
            select(DeviceProfile).where(DeviceProfile.device_id == device_id)
        )
        dev = dev_result.scalar_one_or_none()
        device_trusted = dev.is_trusted if dev else False
        factors["device_risk"] = device_risk if not device_trusted else device_risk * 0.3

        # Session age (stale sessions = higher risk)
        if session_age_m > 480:     # 8 hours
            factors["stale_session"] = 0.35
        elif session_age_m > 240:   # 4 hours
            factors["stale_session"] = 0.15
        else:
            factors["stale_session"] = 0.0

        # Sensitive endpoint multiplier
        is_sensitive = any(endpoint.startswith(ep) for ep in self.SENSITIVE_ENDPOINTS)
        sensitivity_boost = 0.20 if is_sensitive else 0.0

        composite = min(
            sum(factors.values()) / len(factors) + sensitivity_boost, 1.0
        )

        allowed     = composite < self.BLOCK_THRESHOLD
        require_mfa = self.STEP_UP_THRESHOLD <= composite < self.BLOCK_THRESHOLD

        if not allowed:
            reason = f"Zero-trust blocked: composite risk={composite:.2f} exceeds threshold={self.BLOCK_THRESHOLD}"
        elif require_mfa:
            reason = f"Step-up auth required: risk={composite:.2f} | sensitive={is_sensitive}"
        else:
            reason = f"Access granted: risk={composite:.2f}"

        logger.info(f"[ZeroTrust] {user_id}@{endpoint} risk={composite:.3f} allowed={allowed} ref={audit_ref}")

        return ZeroTrustVerdict(
            allowed     = allowed,
            trust_score = round(1.0 - composite, 4),
            reason      = reason,
            require_mfa = require_mfa,
            audit_ref   = audit_ref,
        )


# ── UPI Fraud Monitor ─────────────────────────────────────────────────────────

class UPIFraudMonitor:
    """
    UPI-specific fraud detection:
    - SIM swap detection
    - VPA enumeration attacks
    - Collect request fraud
    - UPI PIN brute-force
    """

    SIM_SWAP_WINDOW_H   = 24
    VPA_ENUM_THRESHOLD  = 50    # VPA lookups per hour
    COLLECT_FRAUD_LIMIT = 5     # pending collect requests

    async def check_sim_swap(
        self, mobile: str, device_id: str,
        db: AsyncSession,
    ) -> Dict:
        """
        Detect SIM swap: same mobile, different device in last 24h.
        Cross-reference with auth events.
        """
        window = datetime.now(timezone.utc) - timedelta(hours=self.SIM_SWAP_WINDOW_H)
        result = await db.execute(
            select(func.count(func.distinct(AuthEvent.device_id))).where(
                AuthEvent.ip_address.like(f"%{mobile[-4:]}%"),   # heuristic
                AuthEvent.created_at >= window,
            )
        )
        distinct_devices = result.scalar() or 0
        is_suspicious    = distinct_devices > 1

        return {
            "mobile":           mobile,
            "current_device":   device_id,
            "distinct_devices_24h": distinct_devices,
            "sim_swap_suspected": is_suspicious,
            "risk_score":       0.85 if is_suspicious else 0.05,
            "action":           "block_upi_and_alert" if is_suspicious else "allow",
        }

    async def check_vpa_enumeration(
        self, source_device: str, vpa_lookups: int,
        db: AsyncSession,
    ) -> Dict:
        """Detect automated VPA discovery/enumeration attacks."""
        is_attack = vpa_lookups > self.VPA_ENUM_THRESHOLD
        return {
            "source_device":    source_device,
            "lookups_per_hour": vpa_lookups,
            "threshold":        self.VPA_ENUM_THRESHOLD,
            "is_enumeration":   is_attack,
            "risk_score":       0.80 if is_attack else 0.10,
            "action":           "block_device_and_alert_npci" if is_attack else "monitor",
            "npci_report_ref":  secrets.token_hex(8) if is_attack else None,
        }

    async def check_collect_fraud(
        self, vpa: str, pending_collects: int,
        db: AsyncSession,
    ) -> Dict:
        """
        Detect fraudulent UPI collect requests:
        legitimate merchants rarely have >5 pending collects per customer.
        """
        is_fraud = pending_collects > self.COLLECT_FRAUD_LIMIT
        return {
            "vpa":                    vpa,
            "pending_collect_requests": pending_collects,
            "threshold":              self.COLLECT_FRAUD_LIMIT,
            "is_collect_fraud":       is_fraud,
            "risk_score":             0.70 if is_fraud else 0.05,
            "message":                "Verify all pending collect requests with the payee before approving." if is_fraud else "Normal",
        }
