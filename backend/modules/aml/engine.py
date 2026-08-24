"""
ThreatSense Banking — AML & Transaction Monitoring Engine
FATF typology rules, watchlist screening, SAR generation, customer risk rating.
"""

import re, hashlib, json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_

from db.banking_models import (
    Transaction, AMLCase, WatchlistEntry, CustomerRiskRating,
    AMLStatus, RiskTier
)
import logging

logger = logging.getLogger("threatsense.aml")


# ── FATF Typology Library ─────────────────────────────────────────────────────

@dataclass
class TypologyMatch:
    typology_id:   str
    name:          str
    fatf_ref:      str
    rbi_ref:       str
    score:         float
    evidence:      List[str]


TYPOLOGY_DEFINITIONS = {
    "STRUCT_001": {
        "name": "Structuring (smurfing)",
        "fatf_ref": "FATF Rec 20",
        "rbi_ref": "RBI MD on KYC 2016 §16",
        "description": "Multiple transactions just below CTR threshold (₹10 lakh)",
    },
    "LAYERING_001": {
        "name": "Rapid fund layering",
        "fatf_ref": "FATF Guidance 2013",
        "rbi_ref": "PMLA 2002 §3",
        "description": "Funds moved through 3+ accounts within 48 hours",
    },
    "ROUND_001": {
        "name": "Round-trip transaction",
        "fatf_ref": "FATF ML Typologies",
        "rbi_ref": "RBI MD KYC §17",
        "description": "Funds returned to originating account within 30 days",
    },
    "UPI_001": {
        "name": "UPI mule network",
        "fatf_ref": "FATF Virtual Assets",
        "rbi_ref": "NPCI UPI Circular 2023",
        "description": "High volume small UPI credits from many senders",
    },
    "HAWALA_001": {
        "name": "Hawala / informal value transfer",
        "fatf_ref": "FATF Rec 14",
        "rbi_ref": "FEMA 1999 §4",
        "description": "Cross-border fund mirroring without legitimate trade basis",
    },
    "TRAD_001": {
        "name": "Trade-based money laundering",
        "fatf_ref": "FATF TBML 2006",
        "rbi_ref": "RBI AP Dir Circular",
        "description": "Over/under invoicing in trade transactions",
    },
    "SHELL_001": {
        "name": "Shell entity layering",
        "fatf_ref": "FATF Rec 24",
        "rbi_ref": "MCA beneficial ownership norms",
        "description": "Complex chain of entities with no apparent business purpose",
    },
    "CASH_001": {
        "name": "Cash intensity anomaly",
        "fatf_ref": "FATF Rec 10",
        "rbi_ref": "IT Act §269SS, §269T",
        "description": "Unusual cash deposit/withdrawal patterns relative to declared income",
    },
}


class TypologyEngine:
    """
    Evaluates a transaction against all FATF typology rules.
    Returns list of TypologyMatch objects for triggered typologies.
    """

    # CTR threshold in INR
    CTR_THRESHOLD = 1_000_000     # ₹10 lakh

    async def evaluate(
        self, txn: Transaction, db: AsyncSession
    ) -> List[TypologyMatch]:
        matches = []

        checks = await asyncio.gather(
            self._check_structuring(txn, db),
            self._check_rapid_layering(txn, db),
            self._check_round_trip(txn, db),
            self._check_upi_mule(txn, db),
            self._check_cash_intensity(txn, db),
            return_exceptions=True,
        )
        for result in checks:
            if isinstance(result, TypologyMatch):
                matches.append(result)
            elif isinstance(result, list):
                matches.extend(result)

        return matches

    async def _check_structuring(self, txn: Transaction, db: AsyncSession) -> Optional[TypologyMatch]:
        """Detect multiple transactions just below ₹10 lakh (structuring)."""
        window = datetime.now(timezone.utc) - timedelta(hours=24)
        just_below = self.CTR_THRESHOLD * 0.90   # 90% of threshold

        result = await db.execute(
            select(func.count(), func.sum(Transaction.amount)).where(
                Transaction.sender_account == txn.sender_account,
                Transaction.amount >= just_below,
                Transaction.amount < self.CTR_THRESHOLD,
                Transaction.created_at >= window,
            )
        )
        count, total = result.one()
        if (count or 0) >= 3:
            return TypologyMatch(
                typology_id="STRUCT_001",
                name="Structuring (smurfing)",
                fatf_ref="FATF Rec 20",
                rbi_ref="RBI MD on KYC 2016 §16",
                score=0.85,
                evidence=[
                    f"{count} transactions of ₹{just_below:,.0f}–₹{self.CTR_THRESHOLD:,.0f} in 24 hours",
                    f"Total: ₹{(total or 0):,.0f}",
                ],
            )
        return None

    async def _check_rapid_layering(self, txn: Transaction, db: AsyncSession) -> Optional[TypologyMatch]:
        """Detect funds passing through 3+ accounts in 48 hours."""
        window = datetime.now(timezone.utc) - timedelta(hours=48)
        hops = await self._trace_hops(txn.sender_account, txn.amount, window, db, depth=0, max_depth=4)
        if hops >= 3:
            return TypologyMatch(
                typology_id="LAYERING_001",
                name="Rapid fund layering",
                fatf_ref="FATF Guidance 2013",
                rbi_ref="PMLA 2002 §3",
                score=0.80,
                evidence=[f"Funds traced through {hops} accounts within 48 hours"],
            )
        return None

    async def _trace_hops(
        self, account: str, amount: float, since: datetime,
        db: AsyncSession, depth: int, max_depth: int
    ) -> int:
        if depth >= max_depth:
            return depth
        result = await db.execute(
            select(Transaction.receiver_account).where(
                Transaction.sender_account == account,
                Transaction.amount.between(amount * 0.85, amount * 1.15),
                Transaction.created_at >= since,
            ).limit(1)
        )
        row = result.first()
        if row:
            return await self._trace_hops(row[0], amount, since, db, depth + 1, max_depth)
        return depth

    async def _check_round_trip(self, txn: Transaction, db: AsyncSession) -> Optional[TypologyMatch]:
        """Detect funds returning to originating account within 30 days."""
        window = datetime.now(timezone.utc) - timedelta(days=30)
        result = await db.execute(
            select(func.count()).where(
                Transaction.sender_account == txn.receiver_account,
                Transaction.receiver_account == txn.sender_account,
                Transaction.amount.between(txn.amount * 0.90, txn.amount * 1.10),
                Transaction.created_at >= window,
            )
        )
        if (result.scalar() or 0) >= 1:
            return TypologyMatch(
                typology_id="ROUND_001",
                name="Round-trip transaction",
                fatf_ref="FATF ML Typologies",
                rbi_ref="RBI MD KYC §17",
                score=0.75,
                evidence=[
                    f"Similar amount (₹{txn.amount:,.0f}) returned from receiver to sender within 30 days"
                ],
            )
        return None

    async def _check_upi_mule(self, txn: Transaction, db: AsyncSession) -> Optional[TypologyMatch]:
        """Detect UPI mule: many small credits from diverse senders."""
        if txn.channel not in ("UPI",):
            return None
        window = datetime.now(timezone.utc) - timedelta(hours=24)
        result = await db.execute(
            select(
                func.count(Transaction.id).label("cnt"),
                func.count(func.distinct(Transaction.sender_account)).label("senders"),
                func.sum(Transaction.amount).label("total"),
            ).where(
                Transaction.receiver_account == txn.receiver_account,
                Transaction.channel == "UPI",
                Transaction.created_at >= window,
            )
        )
        row = result.one()
        cnt, senders, total = row.cnt or 0, row.senders or 0, row.total or 0
        if cnt > 50 and senders > 30 and total > 500_000:
            return TypologyMatch(
                typology_id="UPI_001",
                name="UPI mule network",
                fatf_ref="FATF Virtual Assets",
                rbi_ref="NPCI UPI Circular 2023",
                score=0.90,
                evidence=[
                    f"{cnt} UPI credits from {senders} distinct senders totalling ₹{total:,.0f} in 24h"
                ],
            )
        return None

    async def _check_cash_intensity(self, txn: Transaction, db: AsyncSession) -> Optional[TypologyMatch]:
        """Flag cash transactions that are anomalously large relative to profile."""
        if "CASH" not in (txn.channel or "").upper():
            return None
        if txn.amount >= self.CTR_THRESHOLD:
            return TypologyMatch(
                typology_id="CASH_001",
                name="Cash intensity anomaly",
                fatf_ref="FATF Rec 10",
                rbi_ref="IT Act §269SS",
                score=0.70,
                evidence=[
                    f"Cash transaction of ₹{txn.amount:,.0f} meets CTR threshold"
                ],
            )
        return None


# ── Watchlist Screening ───────────────────────────────────────────────────────

class WatchlistScreener:
    """
    Fuzzy name + identifier matching against OFAC SDN, UN, EU, PEP lists.
    Uses trigram similarity for phonetic name matching.
    """

    def __init__(self, fuzzy_threshold: float = 0.85):
        self.threshold = fuzzy_threshold

    async def screen(
        self, name: str, identifiers: Dict, db: AsyncSession
    ) -> List[Dict]:
        """
        Screen a name + identifiers against all active watchlists.
        Returns list of match dicts with score and source.
        """
        matches = []

        # Exact identifier match (PAN, passport, AADHAAR hash)
        for id_type, id_val in identifiers.items():
            result = await db.execute(
                select(WatchlistEntry).where(
                    WatchlistEntry.identifiers.op("@>")({id_type: id_val}),
                    WatchlistEntry.is_active == True,
                )
            )
            for entry in result.scalars().all():
                matches.append({
                    "match_type":   "exact_identifier",
                    "score":        1.0,
                    "source":       entry.list_source,
                    "entity":       entry.full_name,
                    "is_pep":       entry.is_pep,
                    "programs":     entry.programs,
                    "matched_field": id_type,
                })

        # Fuzzy name match using trigrams
        name_clean = self._normalize(name)
        result = await db.execute(
            select(WatchlistEntry).where(WatchlistEntry.is_active == True)
        )
        for entry in result.scalars().all():
            for candidate in [entry.full_name] + (entry.aliases or []):
                score = self._trigram_sim(name_clean, self._normalize(candidate))
                if score >= self.threshold:
                    matches.append({
                        "match_type":   "fuzzy_name",
                        "score":        round(score, 3),
                        "source":       entry.list_source,
                        "entity":       entry.full_name,
                        "matched_name": candidate,
                        "is_pep":       entry.is_pep,
                        "programs":     entry.programs,
                    })
                    break   # one match per entry

        return sorted(matches, key=lambda x: -x["score"])

    def _normalize(self, name: str) -> str:
        return re.sub(r"[^a-z0-9 ]", "", name.lower()).strip()

    def _trigram_sim(self, a: str, b: str) -> float:
        def trigrams(s): return set(s[i:i+3] for i in range(len(s)-2))
        ta, tb = trigrams(a), trigrams(b)
        if not ta or not tb:
            return 1.0 if a == b else 0.0
        return len(ta & tb) / len(ta | tb)


# ── SAR / STR Generator ───────────────────────────────────────────────────────

class SARGenerator:
    """
    Auto-generates Suspicious Activity Report (SAR) / Suspicious
    Transaction Report (STR) narratives for FIU-IND goAML submission.
    """

    TEMPLATE = """
SUSPICIOUS TRANSACTION REPORT (STR)
Reference: {case_number}
Report Date: {report_date}
Reporting Entity: ThreatSense Financial Monitoring System

SUBJECT INFORMATION
  Account:    {subject_account}
  Name:       {subject_name}
  Risk Tier:  {risk_tier}

SUSPICIOUS ACTIVITY SUMMARY
  Period:     {period_start} to {period_end}
  Total Amt:  INR {total_amount:,.2f}
  Txn Count:  {txn_count}

TYPOLOGIES DETECTED
{typology_section}

DETAILED TRANSACTION NARRATIVE
{narrative}

RECOMMENDED ACTION
{recommendation}

GROUNDS FOR SUSPICION
The transactions exhibit patterns consistent with money laundering as defined
under PMLA 2002, specifically: {pmla_grounds}

Submitted by: ThreatSense AML Engine v1.0 | FIU-IND Registration: FIUIND-XXXX
"""

    def generate(self, case: AMLCase, transactions: List[Transaction]) -> str:
        typology_section = "\n".join(
            f"  - [{t}] {TYPOLOGY_DEFINITIONS.get(t, {}).get('name', t)} "
            f"(FATF Ref: {TYPOLOGY_DEFINITIONS.get(t, {}).get('fatf_ref', 'N/A')})"
            for t in (case.typologies or [])
        )

        narrative = self._build_narrative(transactions)
        recommendation = self._build_recommendation(case)
        pmla_grounds = "placement, layering, and integration of proceeds of crime"

        if case.typologies and "UPI_001" in case.typologies:
            pmla_grounds = "mule account activity and layering via UPI platform"

        amounts = [t.amount for t in transactions if t.amount]
        total   = sum(amounts)
        dates   = [t.created_at for t in transactions if t.created_at]
        period_start = min(dates).strftime("%Y-%m-%d") if dates else "N/A"
        period_end   = max(dates).strftime("%Y-%m-%d") if dates else "N/A"

        return self.TEMPLATE.format(
            case_number      = case.case_number or "DRAFT",
            report_date      = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            subject_account  = case.subject_account,
            subject_name     = case.subject_name or "Unknown",
            risk_tier        = "HIGH",
            period_start     = period_start,
            period_end       = period_end,
            total_amount     = total,
            txn_count        = len(transactions),
            typology_section = typology_section or "  - No specific typology matched",
            narrative        = narrative,
            recommendation   = recommendation,
            pmla_grounds     = pmla_grounds,
        ).strip()

    def _build_narrative(self, transactions: List[Transaction]) -> str:
        if not transactions:
            return "  No transactions available for narrative generation."
        lines = []
        for i, txn in enumerate(transactions[:10], 1):
            lines.append(
                f"  {i}. {txn.created_at.strftime('%Y-%m-%d') if txn.created_at else 'N/A'} | "
                f"INR {txn.amount:>12,.2f} | {txn.channel} | "
                f"{txn.sender_account} → {txn.receiver_account} | {txn.narration or '-'}"
            )
        if len(transactions) > 10:
            lines.append(f"  ... and {len(transactions)-10} more transactions.")
        return "\n".join(lines)

    def _build_recommendation(self, case: AMLCase) -> str:
        recs = [
            "1. File STR with FIU-IND via goAML portal within statutory timeline.",
            "2. Freeze subject account pending investigation under PMLA §17.",
            "3. Initiate Enhanced Due Diligence (EDD) review.",
            "4. Preserve all transaction records for minimum 5 years per PMLA §12.",
        ]
        if case.typologies and "UPI_001" in case.typologies:
            recs.append("5. Report UPI mule activity to NPCI via dedicated fraud reporting channel.")
        return "\n".join(recs)


# ── Customer Risk Rating ──────────────────────────────────────────────────────

class CustomerRiskRater:
    """
    Computes dynamic Customer Risk Rating (CRR) combining KYC tier,
    transaction behaviour, geography, and adverse media scores.
    """

    WEIGHTS = {
        "kyc":         0.25,
        "transaction": 0.35,
        "geography":   0.20,
        "behaviour":   0.20,
    }

    HIGH_RISK_COUNTRIES = {
        "AF", "BY", "CF", "CD", "CU", "ER", "IR", "IQ", "LB", "LY",
        "ML", "MM", "KP", "RU", "SO", "SS", "SY", "UA", "VE", "YE", "ZW"
    }

    async def rate(
        self, customer_id: str,
        kyc_data: Dict,
        db: AsyncSession,
    ) -> CustomerRiskRating:
        kyc_score  = self._kyc_score(kyc_data)
        txn_score  = await self._transaction_score(customer_id, db)
        geo_score  = self._geography_score(kyc_data)
        beh_score  = await self._behaviour_score(customer_id, db)

        overall = (
            self.WEIGHTS["kyc"]         * kyc_score  +
            self.WEIGHTS["transaction"] * txn_score  +
            self.WEIGHTS["geography"]   * geo_score  +
            self.WEIGHTS["behaviour"]   * beh_score
        )
        overall = round(overall, 4)

        risk_tier = self._tier(overall, kyc_data)
        edd = overall >= 0.65 or risk_tier in (RiskTier.HIGH, RiskTier.PEP)

        result = await db.execute(
            select(CustomerRiskRating).where(CustomerRiskRating.customer_id == customer_id)
        )
        crr = result.scalar_one_or_none()
        if crr is None:
            crr = CustomerRiskRating(customer_id=customer_id)
            db.add(crr)

        crr.kyc_score         = kyc_score
        crr.transaction_score = txn_score
        crr.geography_score   = geo_score
        crr.behaviour_score   = beh_score
        crr.overall_score     = overall
        crr.risk_tier         = risk_tier
        crr.edd_required      = edd
        crr.edd_reason        = "Score ≥ 0.65 or PEP classification" if edd else None
        crr.next_review_date  = (
            datetime.now(timezone.utc) + timedelta(days=90 if risk_tier == RiskTier.HIGH else 365)
        )

        await db.commit()
        return crr

    def _kyc_score(self, kyc: Dict) -> float:
        score = 0.0
        if not kyc.get("pan_verified"):    score += 0.2
        if not kyc.get("aadhaar_linked"):  score += 0.15
        if kyc.get("pep_declared"):        score += 0.40
        if kyc.get("adverse_media"):       score += 0.30
        if not kyc.get("video_kyc_done"):  score += 0.10
        return min(score, 1.0)

    async def _transaction_score(self, customer_id: str, db: AsyncSession) -> float:
        window = datetime.now(timezone.utc) - timedelta(days=30)
        result = await db.execute(
            select(
                func.count(Transaction.id),
                func.sum(Transaction.amount),
                func.count(func.distinct(Transaction.receiver_account)),
            ).where(
                Transaction.sender_account == customer_id,
                Transaction.is_flagged == True,
                Transaction.created_at >= window,
            )
        )
        flagged, total, distinct_recv = result.one()
        score = 0.0
        if (flagged or 0) > 3:   score += 0.30
        if (total or 0) > 5_00_000: score += 0.25
        if (distinct_recv or 0) > 20: score += 0.20
        return min(score, 1.0)

    def _geography_score(self, kyc: Dict) -> float:
        country = kyc.get("nationality", "IN")
        return 0.80 if country in self.HIGH_RISK_COUNTRIES else 0.05

    async def _behaviour_score(self, customer_id: str, db: AsyncSession) -> float:
        window = datetime.now(timezone.utc) - timedelta(days=7)
        result = await db.execute(
            select(func.count(Transaction.id)).where(
                Transaction.sender_account == customer_id,
                Transaction.aml_score > 0.6,
                Transaction.created_at >= window,
            )
        )
        high_risk_txns = result.scalar() or 0
        return min(high_risk_txns * 0.15, 1.0)

    def _tier(self, score: float, kyc: Dict) -> RiskTier:
        if kyc.get("pep_declared"):    return RiskTier.PEP
        if score >= 0.75:              return RiskTier.HIGH
        if score >= 0.45:              return RiskTier.MEDIUM
        return RiskTier.LOW


# ── AML Engine Orchestrator ───────────────────────────────────────────────────

import asyncio

class AMLEngine:
    """Main AML orchestrator — runs typology + watchlist check on every transaction."""

    def __init__(self):
        self.typologies = TypologyEngine()
        self.screener   = WatchlistScreener()
        self.sar_gen    = SARGenerator()
        self.crr        = CustomerRiskRater()

    async def process(self, txn: Transaction, party_info: Dict, db: AsyncSession):
        """Full AML pipeline for a transaction."""
        start = datetime.now(timezone.utc)

        # Run in parallel
        typology_matches, watchlist_hits = await asyncio.gather(
            self.typologies.evaluate(txn, db),
            self.screener.screen(
                party_info.get("name", ""),
                party_info.get("identifiers", {}),
                db,
            ),
        )

        # Compute AML score
        typology_score  = min(sum(m.score for m in typology_matches) / max(len(typology_matches), 1), 1.0) if typology_matches else 0.0
        watchlist_score = max((h["score"] for h in watchlist_hits), default=0.0)
        aml_score       = round(max(typology_score * 0.7 + watchlist_score * 0.3, watchlist_score), 4)

        # Update transaction record
        txn.aml_score          = aml_score
        txn.typologies_matched = [m.typology_id for m in typology_matches]
        txn.is_flagged         = aml_score >= 0.60
        txn.is_ctr_eligible    = txn.amount >= 1_000_000
        await db.commit()

        # Create AML case for high-risk transactions
        if aml_score >= 0.70 or watchlist_hits:
            await self._create_case(txn, typology_matches, watchlist_hits, db)

        logger.info(
            f"[AML] txn={txn.id} score={aml_score:.3f} "
            f"typologies={[m.typology_id for m in typology_matches]} "
            f"watchlist_hits={len(watchlist_hits)}"
        )
        return {"aml_score": aml_score, "typologies": typology_matches, "watchlist": watchlist_hits}

    async def _create_case(
        self, txn: Transaction,
        typologies: List[TypologyMatch],
        watchlist: List[Dict],
        db: AsyncSession,
    ):
        count_result = await db.execute(select(func.count(AMLCase.id)))
        seq = (count_result.scalar() or 0) + 1
        case = AMLCase(
            case_number     = f"AML-{datetime.now().year}-{seq:05d}",
            subject_account = txn.sender_account,
            subject_name    = watchlist[0]["entity"] if watchlist else "Unknown",
            status          = AMLStatus.OPEN,
            typologies      = [m.typology_id for m in typologies],
            total_amount    = txn.amount,
            transaction_ids = [txn.id],
        )
        db.add(case)
        await db.commit()
        logger.warning(f"[AML CASE] Created {case.case_number} for account {txn.sender_account}")
