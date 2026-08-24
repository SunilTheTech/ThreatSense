"""
ThreatSense Banking — Real-Time Fraud Detection Engine
Sub-100ms scoring pipeline for card, ATO, synthetic identity, and mule detection.
"""

import asyncio
import hashlib
import hmac
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set, Tuple

import numpy as np
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from db.banking_models import FraudEvent, DeviceProfile, Transaction, FraudType
import logging

logger = logging.getLogger("threatsense.fraud")


# ── Data structures ───────────────────────────────────────────────────────────

@dataclass
class TransactionContext:
    """Enriched transaction context fed into the fraud scorer."""
    transaction_id:     str
    user_id:            Optional[str]
    account_id:         str
    card_bin:           str
    card_last4:         str
    amount:             float
    currency:           str
    merchant_id:        str
    merchant_mcc:       str
    channel:            str          # CNP / CP / UPI / NEFT
    ip_address:         str
    device_id:          str
    device_fingerprint: Dict
    geo_country:        str
    geo_city:           str
    geo_lat:            float
    geo_lon:            float
    timestamp:          datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class FraudScore:
    """Aggregated output of the fraud scoring pipeline."""
    transaction_id:  str
    overall_score:   float           # 0-1 composite
    fraud_type:      str
    decision:        str             # approve / review / decline
    rules_fired:     List[str]
    feature_scores:  Dict[str, float]
    velocity_flags:  List[str]
    device_risk:     float
    geo_risk:        float
    response_ms:     int
    explanation:     str


# ── Velocity rules ────────────────────────────────────────────────────────────

class VelocityChecker:
    """
    Redis-backed sliding window velocity checks.
    Counts transactions / total amount over multiple time windows.
    """

    WINDOWS = [
        ("1m",  60),
        ("5m",  300),
        ("1h",  3600),
        ("24h", 86400),
    ]

    # Bank-grade thresholds
    THRESHOLDS = {
        "card_txn_count_1m":    3,
        "card_txn_count_5m":    6,
        "card_txn_count_1h":    15,
        "card_txn_count_24h":   40,
        "card_amount_1h":       50000,    # INR
        "card_amount_24h":      200000,
        "account_failed_1h":    5,
        "ip_txn_count_5m":      10,
        "ip_distinct_cards_1h": 5,
        "bin_attack_1m":        20,       # many different cards same BIN
    }

    def __init__(self, redis_client=None):
        self._redis = redis_client
        self._local: Dict[str, List] = {}   # fallback in-memory

    async def check(self, ctx: TransactionContext) -> Tuple[Dict[str, int], List[str]]:
        """
        Returns (velocity_counts, flags_triggered).
        Each flag is a human-readable string describing the breach.
        """
        counts = {}
        flags  = []

        now = int(ctx.timestamp.timestamp())

        # Per-card velocity
        for label, seconds in self.WINDOWS:
            count = await self._count(f"card:{ctx.card_bin}{ctx.card_last4}", now, seconds)
            amount = await self._sum(f"card_amt:{ctx.card_bin}{ctx.card_last4}", now, seconds)
            counts[f"card_txn_{label}"] = count
            counts[f"card_amt_{label}"] = amount

            count_key  = f"card_txn_count_{label}"
            amount_key = f"card_amount_{label}"

            if count_key in self.THRESHOLDS and count > self.THRESHOLDS[count_key]:
                flags.append(f"Card velocity: {count} txns in {label} (limit {self.THRESHOLDS[count_key]})")

            if amount_key in self.THRESHOLDS and amount > self.THRESHOLDS[amount_key]:
                flags.append(f"Card amount velocity: ₹{amount:,.0f} in {label}")

        # Per-IP velocity
        ip_count = await self._count(f"ip:{ctx.ip_address}", now, 300)
        counts["ip_txn_5m"] = ip_count
        if ip_count > self.THRESHOLDS["ip_txn_count_5m"]:
            flags.append(f"IP velocity: {ip_count} txns in 5 min from {ctx.ip_address}")

        # BIN attack (many cards, same BIN prefix)
        bin_count = await self._count(f"bin:{ctx.card_bin}", now, 60)
        counts["bin_txn_1m"] = bin_count
        if bin_count > self.THRESHOLDS["bin_attack_1m"]:
            flags.append(f"BIN attack suspected: {bin_count} txns on BIN {ctx.card_bin} in 1 min")

        return counts, flags

    async def _count(self, key: str, now: int, window_s: int) -> int:
        if self._redis:
            return int(await self._redis.zcount(key, now - window_s, now) or 0)
        events = self._local.get(key, [])
        return sum(1 for ts in events if now - window_s <= ts <= now)

    async def _sum(self, key: str, now: int, window_s: int) -> float:
        if self._redis:
            vals = await self._redis.zrangebyscore(key, now - window_s, now, withscores=True)
            return sum(score for _, score in vals)
        return 0.0


# ── Device fingerprinting ─────────────────────────────────────────────────────

class DeviceFingerprinter:
    """
    Builds and matches device profiles using TLS JA3, canvas hash,
    user-agent entropy, and browser signals.
    """

    RISK_SIGNALS = {
        "tor_exit_node":        0.95,
        "vpn_detected":         0.60,
        "headless_browser":     0.85,
        "automation_tool":      0.90,
        "emulator_detected":    0.80,
        "impossible_timezone":  0.70,
        "font_spoofing":        0.65,
        "new_device_high_value":0.55,
    }

    async def score(self, ctx: TransactionContext, db: AsyncSession) -> Tuple[float, Dict]:
        fp    = ctx.device_fingerprint
        risk  = 0.0
        flags = {}

        # Check headless / automation signals
        ua = fp.get("user_agent", "")
        if any(bot in ua.lower() for bot in ["headless", "phantom", "selenium", "puppeteer", "playwright"]):
            risk = max(risk, self.RISK_SIGNALS["headless_browser"])
            flags["headless_browser"] = True

        # Timezone consistency check
        tz_offset  = fp.get("timezone_offset", 0)
        claim_tz   = fp.get("timezone_name", "")
        if not self._tz_consistent(tz_offset, claim_tz):
            risk = max(risk, self.RISK_SIGNALS["impossible_timezone"])
            flags["impossible_timezone"] = True

        # VPN / datacenter IP detection via ASN
        asn_type = fp.get("asn_type", "")
        if asn_type in ("datacenter", "vpn", "hosting"):
            risk = max(risk, self.RISK_SIGNALS["vpn_detected"])
            flags["vpn_or_datacenter"] = True

        # Tor exit node
        if fp.get("is_tor", False):
            risk = max(risk, self.RISK_SIGNALS["tor_exit_node"])
            flags["tor_exit_node"] = True

        # New device for high-value transaction
        device_age_hours = fp.get("device_age_hours", 0)
        if device_age_hours < 1 and ctx.amount > 50000:
            risk = max(risk, self.RISK_SIGNALS["new_device_high_value"])
            flags["new_device_high_value"] = True

        # Look up stored device profile
        result = await db.execute(
            select(DeviceProfile).where(DeviceProfile.device_id == ctx.device_id)
        )
        profile = result.scalar_one_or_none()
        if profile and profile.risk_score > 0.7:
            risk = max(risk, profile.risk_score)
            flags["known_risky_device"] = True

        return round(min(risk, 1.0), 4), flags

    def _tz_consistent(self, offset_min: int, tz_name: str) -> bool:
        """Basic timezone offset vs name consistency."""
        known_offsets = {
            "Asia/Kolkata": 330, "UTC": 0, "America/New_York": -300,
            "Europe/London": 0,  "Asia/Dubai": 240, "Asia/Singapore": 480,
        }
        expected = known_offsets.get(tz_name)
        if expected is None:
            return True   # unknown TZ, can't validate
        return abs(offset_min - expected) < 60


# ── Card fraud rules ──────────────────────────────────────────────────────────

class CardFraudRules:
    """
    Expert rule system for card fraud.
    Each rule returns (score_contribution, rule_name) if triggered.
    """

    async def evaluate(
        self, ctx: TransactionContext,
        velocity: Dict[str, int],
        db: AsyncSession,
    ) -> List[Tuple[float, str]]:
        results = []

        # Rule: International card used domestically unusual
        if ctx.geo_country not in ("IN",) and ctx.channel == "CP":
            results.append((0.4, "INTL_CARD_DOMESTIC_CP"))

        # Rule: Amount just below reporting threshold (structuring signal)
        # INR cash transaction reporting threshold = ₹10 lakh
        if 900000 <= ctx.amount <= 999999:
            results.append((0.55, "STRUCTURING_AMOUNT"))

        # Rule: High-value CNP on new device
        if ctx.channel == "CNP" and ctx.amount > 100000:
            if velocity.get("card_txn_24h", 0) < 3:
                results.append((0.45, "HIGH_VALUE_CNP_LOW_HISTORY"))

        # Rule: Rapid location change (impossible travel)
        # In production: compare geo against previous transaction geo + time delta
        if await self._impossible_travel(ctx, db):
            results.append((0.85, "IMPOSSIBLE_TRAVEL"))

        # Rule: Merchant category mismatch (card used at unusual MCC)
        if await self._mcc_anomaly(ctx, db):
            results.append((0.40, "MCC_ANOMALY"))

        # Rule: Round-number amounts (common in testing stolen cards)
        if ctx.amount % 1000 == 0 and ctx.amount >= 5000:
            results.append((0.20, "ROUND_NUMBER_AMOUNT"))

        # Rule: Weekend / off-hours high value
        if ctx.timestamp.weekday() >= 5 and ctx.timestamp.hour in range(0, 5):
            if ctx.amount > 50000:
                results.append((0.35, "OFFHOURS_HIGH_VALUE"))

        return results

    async def _impossible_travel(self, ctx: TransactionContext, db: AsyncSession) -> bool:
        cutoff = ctx.timestamp - timedelta(hours=2)
        result = await db.execute(
            select(FraudEvent.geo_location, FraudEvent.created_at)
            .where(
                FraudEvent.account_id == ctx.account_id,
                FraudEvent.created_at >= cutoff,
                FraudEvent.created_at < ctx.timestamp,
            )
            .order_by(FraudEvent.created_at.desc())
            .limit(1)
        )
        row = result.first()
        if not row or not row[0]:
            return False

        prev_geo = row[0]
        prev_lat = prev_geo.get("lat", 0)
        prev_lon = prev_geo.get("lon", 0)
        time_delta_h = (ctx.timestamp - row[1]).total_seconds() / 3600

        # Haversine distance
        import math
        R = 6371
        dlat = math.radians(ctx.geo_lat - prev_lat)
        dlon = math.radians(ctx.geo_lon - prev_lon)
        a = math.sin(dlat/2)**2 + math.cos(math.radians(prev_lat)) * math.cos(math.radians(ctx.geo_lat)) * math.sin(dlon/2)**2
        dist_km = R * 2 * math.atan2(math.sqrt(a), math.sqrt(1-a))

        # If distance > 900 km and time < 2 hours → impossible travel
        return dist_km > 900 and time_delta_h < 2

    async def _mcc_anomaly(self, ctx: TransactionContext, db: AsyncSession) -> bool:
        """Check if this MCC has never been used by this account."""
        cutoff = datetime.now(timezone.utc) - timedelta(days=90)
        result = await db.execute(
            select(func.count(FraudEvent.id)).where(
                FraudEvent.account_id == ctx.account_id,
                FraudEvent.merchant_category == ctx.merchant_mcc,
                FraudEvent.created_at >= cutoff,
            )
        )
        return (result.scalar() or 0) == 0


# ── Main Fraud Scoring Engine ─────────────────────────────────────────────────

class FraudScoringEngine:
    """
    Main entry point — orchestrates velocity, device, rules, and ML
    into a single fraud score with <100ms target latency.
    """

    DECLINE_THRESHOLD = 0.80
    REVIEW_THRESHOLD  = 0.45
    HIGH_RISK_AMOUNT  = 500000    # ₹5 lakh auto-decline if score > 0.6

    def __init__(self, redis_client=None):
        self.velocity    = VelocityChecker(redis_client)
        self.device      = DeviceFingerprinter()
        self.card_rules  = CardFraudRules()

    async def score(self, ctx: TransactionContext, db: AsyncSession) -> FraudScore:
        t0 = time.perf_counter()

        # Run all checks concurrently
        velocity_counts, velocity_flags = await self.velocity.check(ctx)
        device_risk, device_flags       = await self.device.score(ctx, db)
        rule_hits                       = await self.card_rules.evaluate(ctx, velocity_counts, db)

        # Compute component scores
        velocity_score = min(len(velocity_flags) * 0.25, 1.0)
        rule_score     = min(sum(s for s, _ in rule_hits), 1.0)
        rules_fired    = [name for _, name in rule_hits] + velocity_flags

        # Weighted ensemble
        weights = {"velocity": 0.30, "device": 0.25, "rules": 0.35, "geo": 0.10}
        geo_risk = self._geo_risk(ctx)
        overall  = (
            weights["velocity"] * velocity_score +
            weights["device"]   * device_risk    +
            weights["rules"]    * rule_score      +
            weights["geo"]      * geo_risk
        )
        overall = round(min(overall, 1.0), 4)

        # High-amount override
        if ctx.amount > self.HIGH_RISK_AMOUNT and overall > 0.60:
            overall = min(overall + 0.15, 1.0)
            rules_fired.append("HIGH_AMOUNT_RISK_BOOST")

        # Decision
        if overall >= self.DECLINE_THRESHOLD:
            decision   = "decline"
            fraud_type = self._classify_type(rules_fired)
        elif overall >= self.REVIEW_THRESHOLD:
            decision   = "review"
            fraud_type = self._classify_type(rules_fired)
        else:
            decision   = "approve"
            fraud_type = "none"

        response_ms = int((time.perf_counter() - t0) * 1000)

        explanation = (
            f"Score {overall:.2f}: "
            f"velocity={velocity_score:.2f}, device={device_risk:.2f}, "
            f"rules={rule_score:.2f}, geo={geo_risk:.2f}. "
            f"Rules fired: {', '.join(rules_fired) or 'none'}."
        )

        result = FraudScore(
            transaction_id = ctx.transaction_id,
            overall_score  = overall,
            fraud_type     = fraud_type,
            decision       = decision,
            rules_fired    = rules_fired,
            feature_scores = {
                "velocity": velocity_score,
                "device":   device_risk,
                "rules":    rule_score,
                "geo":      geo_risk,
            },
            velocity_flags = velocity_flags,
            device_risk    = device_risk,
            geo_risk       = geo_risk,
            response_ms    = response_ms,
            explanation    = explanation,
        )

        logger.info(
            f"[FRAUD] txn={ctx.transaction_id} score={overall:.3f} "
            f"decision={decision} latency={response_ms}ms"
        )
        return result

    def _geo_risk(self, ctx: TransactionContext) -> float:
        HIGH_RISK_COUNTRIES = {"NG", "VN", "RO", "PK", "CN", "RU", "UA", "KP"}
        return 0.70 if ctx.geo_country in HIGH_RISK_COUNTRIES else 0.05

    def _classify_type(self, rules: List[str]) -> str:
        if "BIN_ATTACK" in str(rules):          return FraudType.BIN_ATTACK
        if "IMPOSSIBLE_TRAVEL" in str(rules):   return FraudType.ACCOUNT_TAKEOVER
        if "STRUCTURING" in str(rules):         return FraudType.FRIENDLY_FRAUD
        if "HEADLESS" in str(rules):            return FraudType.CARD_NOT_PRESENT
        if rules:                               return FraudType.CARD_NOT_PRESENT
        return "none"

    async def persist(
        self, ctx: TransactionContext, score: FraudScore, db: AsyncSession
    ) -> FraudEvent:
        event = FraudEvent(
            transaction_id   = ctx.transaction_id,
            user_id          = ctx.user_id,
            account_id       = ctx.account_id,
            card_bin         = ctx.card_bin,
            card_last4       = ctx.card_last4,
            fraud_type       = score.fraud_type if score.fraud_type != "none" else FraudType.CARD_NOT_PRESENT,
            fraud_score      = score.overall_score,
            amount           = ctx.amount,
            currency         = ctx.currency,
            merchant_id      = ctx.merchant_id,
            merchant_category= ctx.merchant_mcc,
            device_id        = ctx.device_id,
            device_fingerprint = ctx.device_fingerprint,
            ip_address       = ctx.ip_address,
            geo_location     = {"country": ctx.geo_country, "city": ctx.geo_city, "lat": ctx.geo_lat, "lon": ctx.geo_lon},
            velocity_data    = score.velocity_flags,
            ml_features      = score.feature_scores,
            rule_triggers    = score.rules_fired,
            decision         = score.decision,
            response_ms      = score.response_ms,
        )
        db.add(event)
        await db.commit()
        return event


# ── Singleton ─────────────────────────────────────────────────────────────────
_instance: Optional[FraudScoringEngine] = None

def get_fraud_engine(redis_client=None) -> FraudScoringEngine:
    global _instance
    if _instance is None:
        _instance = FraudScoringEngine(redis_client)
    return _instance
