"""
ThreatSense Banking — Threat Intelligence Module
IOC feed ingestion, enrichment pipeline, credential exposure, dark web monitoring.
"""

import asyncio
import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass

import httpx
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_

from db.banking_models import IOCEntry, CredentialExposure
import logging

logger = logging.getLogger("threatsense.threat_intel")


# ── IOC Types ─────────────────────────────────────────────────────────────────

IOC_TYPES   = ("ip", "domain", "url", "hash_md5", "hash_sha256", "email", "asn", "cidr")
TLP_LEVELS  = ("WHITE", "GREEN", "AMBER", "RED")

FEED_SOURCES = {
    "CERT_IN":   {"url": "https://www.cert-in.org.in/feeds/ioc.json",  "tlp": "GREEN",  "format": "json"},
    "FS_ISAC":   {"url": "https://api.fs-isac.com/v1/iocs",            "tlp": "AMBER",  "format": "stix2"},
    "ABUSEIPDB": {"url": "https://api.abuseipdb.com/api/v2/blacklist", "tlp": "GREEN",  "format": "csv"},
    "EMERGING":  {"url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "tlp": "WHITE", "format": "txt"},
}


# ── IOC Enrichment Pipeline ───────────────────────────────────────────────────

@dataclass
class EnrichmentResult:
    ioc_value:      str
    ioc_type:       str
    is_malicious:   bool
    confidence:     float
    sources_hit:    List[str]
    threat_types:   List[str]
    mitre_ttps:     List[str]
    geo_info:       Dict
    asn_info:       Dict
    first_seen:     Optional[str]
    last_seen:      Optional[str]
    tags:           List[str]
    raw_data:       Dict


class ThreatIntelEngine:
    """
    Aggregates threat intelligence from multiple feeds and enriches
    every telemetry event / IOC with contextual threat data.

    Integrates with:
    - CERT-In (India national CSIRT)
    - FS-ISAC (Financial services ISAC)
    - AbuseIPDB
    - Emerging Threats
    - VirusTotal (via API key)
    - Shodan (via API key)
    """

    def __init__(
        self,
        virustotal_key: Optional[str] = None,
        shodan_key:     Optional[str] = None,
        abuseipdb_key:  Optional[str] = None,
    ):
        self.vt_key      = virustotal_key
        self.shodan_key  = shodan_key
        self.abuse_key   = abuseipdb_key

    async def enrich(self, value: str, ioc_type: str, db: AsyncSession) -> EnrichmentResult:
        """Main enrichment entry point — queries all available sources."""
        results   = {}
        db_result = await self._check_local_db(value, ioc_type, db)

        # Parallel external lookups
        tasks = []
        if ioc_type == "ip":
            tasks.append(self._enrich_abuseipdb(value))
            tasks.append(self._enrich_shodan(value))
        if ioc_type in ("hash_md5", "hash_sha256"):
            tasks.append(self._enrich_virustotal(value))
        if ioc_type == "domain":
            tasks.append(self._enrich_virustotal(value))

        external_results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in external_results:
            if isinstance(r, dict):
                results.update(r)

        # Synthesise
        is_malicious = (
            db_result.get("matched")
            or results.get("abuseipdb_score", 0) > 50
            or results.get("vt_positives", 0) > 3
        )
        confidence = self._compute_confidence(db_result, results)

        enriched = EnrichmentResult(
            ioc_value    = value,
            ioc_type     = ioc_type,
            is_malicious = is_malicious,
            confidence   = confidence,
            sources_hit  = [k for k, v in results.items() if v],
            threat_types = results.get("threat_types", []),
            mitre_ttps   = db_result.get("mitre_ttps", []),
            geo_info     = results.get("geo_info", {}),
            asn_info     = results.get("asn_info", {}),
            first_seen   = results.get("first_seen"),
            last_seen    = results.get("last_seen"),
            tags         = db_result.get("tags", []) + results.get("tags", []),
            raw_data     = results,
        )

        # Update hit count in DB
        if db_result.get("entry_id"):
            await self._increment_hit(db_result["entry_id"], db)

        logger.info(f"[TI ENRICH] {ioc_type}:{value} malicious={is_malicious} conf={confidence:.2f}")
        return enriched

    async def _check_local_db(self, value: str, ioc_type: str, db: AsyncSession) -> Dict:
        result = await db.execute(
            select(IOCEntry).where(
                IOCEntry.ioc_type == ioc_type,
                IOCEntry.value    == value,
                IOCEntry.is_active== True,
                IOCEntry.expiry   > datetime.now(timezone.utc),
            )
        )
        entry = result.scalar_one_or_none()
        if entry:
            return {
                "matched":    True,
                "entry_id":   entry.id,
                "source":     entry.source,
                "confidence": entry.confidence,
                "severity":   entry.severity,
                "mitre_ttps": entry.mitre_ttps or [],
                "tags":       entry.tags or [],
            }
        return {"matched": False}

    async def _enrich_abuseipdb(self, ip: str) -> Dict:
        if not self.abuse_key:
            return {"abuseipdb_score": 0}
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    headers={"Key": self.abuse_key, "Accept": "application/json"},
                )
                data = resp.json().get("data", {})
                return {
                    "abuseipdb_score":    data.get("abuseConfidenceScore", 0),
                    "abuseipdb_reports":  data.get("totalReports", 0),
                    "isp":                data.get("isp", ""),
                    "domain":             data.get("domain", ""),
                    "usage_type":         data.get("usageType", ""),
                    "geo_info":           {"country": data.get("countryCode", "")},
                    "last_seen":          data.get("lastReportedAt", ""),
                }
        except Exception as e:
            logger.warning(f"AbuseIPDB lookup failed for {ip}: {e}")
            return {"abuseipdb_score": 0}

    async def _enrich_virustotal(self, value: str) -> Dict:
        if not self.vt_key:
            return {"vt_positives": 0}
        try:
            resource_type = "files" if len(value) in (32, 64) else "domains"
            url = f"https://www.virustotal.com/api/v3/{resource_type}/{value}"
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(url, headers={"x-apikey": self.vt_key})
                if resp.status_code == 200:
                    data   = resp.json().get("data", {}).get("attributes", {})
                    stats  = data.get("last_analysis_stats", {})
                    return {
                        "vt_positives":  stats.get("malicious", 0),
                        "vt_suspicious": stats.get("suspicious", 0),
                        "vt_total":      sum(stats.values()),
                        "threat_types":  list(set(
                            v.get("category", "")
                            for v in data.get("last_analysis_results", {}).values()
                            if v.get("category") == "malicious"
                        )),
                    }
        except Exception as e:
            logger.warning(f"VirusTotal lookup failed: {e}")
        return {"vt_positives": 0}

    async def _enrich_shodan(self, ip: str) -> Dict:
        if not self.shodan_key:
            return {}
        try:
            async with httpx.AsyncClient(timeout=8) as client:
                resp = await client.get(
                    f"https://api.shodan.io/shodan/host/{ip}",
                    params={"key": self.shodan_key},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    return {
                        "open_ports":  data.get("ports", []),
                        "asn_info":    {"asn": data.get("asn", ""), "org": data.get("org", "")},
                        "hostnames":   data.get("hostnames", []),
                        "tags":        data.get("tags", []),
                        "vulns":       list(data.get("vulns", {}).keys()),
                    }
        except Exception as e:
            logger.warning(f"Shodan lookup failed for {ip}: {e}")
        return {}

    def _compute_confidence(self, db_result: Dict, external: Dict) -> float:
        score = 0.0
        if db_result.get("matched"):          score += 0.40
        if external.get("abuseipdb_score", 0) > 50: score += 0.25
        if external.get("vt_positives", 0) > 3:     score += 0.30
        if external.get("vulns"):                   score += 0.05
        return round(min(score, 1.0), 4)

    async def _increment_hit(self, entry_id: str, db: AsyncSession):
        result = await db.execute(select(IOCEntry).where(IOCEntry.id == entry_id))
        entry = result.scalar_one_or_none()
        if entry:
            entry.hit_count = (entry.hit_count or 0) + 1
            entry.last_seen = datetime.now(timezone.utc)
            await db.commit()

    # ── Feed ingestion ─────────────────────────────────────────────────────

    async def ingest_feed(self, source_name: str, iocs: List[Dict], db: AsyncSession) -> Dict:
        """
        Bulk-ingest IOCs from a threat feed.
        iocs: list of {type, value, severity, tags, mitre_ttps, confidence, expiry_days}
        """
        added   = 0
        updated = 0

        for ioc_data in iocs:
            value    = ioc_data.get("value", "").strip()
            ioc_type = ioc_data.get("type", "")
            if not value or ioc_type not in IOC_TYPES:
                continue

            existing = await db.execute(
                select(IOCEntry).where(
                    IOCEntry.ioc_type == ioc_type,
                    IOCEntry.value    == value,
                )
            )
            entry = existing.scalar_one_or_none()
            expiry_days = ioc_data.get("expiry_days", 30)

            if entry:
                entry.last_seen  = datetime.now(timezone.utc)
                entry.confidence = max(entry.confidence, ioc_data.get("confidence", 0.5))
                entry.expiry     = datetime.now(timezone.utc) + timedelta(days=expiry_days)
                entry.is_active  = True
                updated += 1
            else:
                entry = IOCEntry(
                    ioc_type   = ioc_type,
                    value      = value,
                    source     = source_name,
                    tlp_level  = ioc_data.get("tlp", "GREEN"),
                    confidence = ioc_data.get("confidence", 0.5),
                    severity   = ioc_data.get("severity", "medium"),
                    tags       = ioc_data.get("tags", []),
                    mitre_ttps = ioc_data.get("mitre_ttps", []),
                    first_seen = datetime.now(timezone.utc),
                    last_seen  = datetime.now(timezone.utc),
                    expiry     = datetime.now(timezone.utc) + timedelta(days=expiry_days),
                    is_active  = True,
                )
                db.add(entry)
                added += 1

        await db.commit()
        logger.info(f"[TI FEED] {source_name}: added={added} updated={updated}")
        return {"source": source_name, "added": added, "updated": updated}


# ── Credential Exposure Monitor ───────────────────────────────────────────────

class CredentialExposureMonitor:
    """
    Monitors for leaked employee / customer credentials via
    HaveIBeenPwned Enterprise API and internal breach databases.
    Triggers forced password resets on match.
    """

    HIBP_API = "https://haveibeenpwned.com/api/v3"

    def __init__(self, hibp_key: Optional[str] = None):
        self.hibp_key = hibp_key

    def _email_hash(self, email: str) -> str:
        return hashlib.sha256(email.lower().strip().encode()).hexdigest()

    async def check_email(self, email: str, user_id: Optional[str], db: AsyncSession) -> Dict:
        """Check a single email against HIBP and local breach DB."""
        email_hash = self._email_hash(email)

        # Check local DB first
        local = await db.execute(
            select(CredentialExposure).where(
                CredentialExposure.email_hash == email_hash,
                CredentialExposure.is_notified == False,
            )
        )
        local_hits = local.scalars().all()

        # Check HIBP if key available
        hibp_hits = []
        if self.hibp_key:
            hibp_hits = await self._query_hibp(email)

        # Persist new breaches
        for breach in hibp_hits:
            existing = await db.execute(
                select(CredentialExposure).where(
                    CredentialExposure.email_hash == email_hash,
                    CredentialExposure.source     == breach["Name"],
                )
            )
            if not existing.scalar_one_or_none():
                exp = CredentialExposure(
                    email_hash   = email_hash,
                    source       = breach.get("Name", "Unknown"),
                    data_classes = breach.get("DataClasses", []),
                    user_id      = user_id,
                )
                db.add(exp)

        await db.commit()

        total_breaches = len(local_hits) + len(hibp_hits)
        has_password   = any(
            "Passwords" in (b.get("DataClasses") or []) for b in hibp_hits
        ) or any(
            "Passwords" in (e.data_classes or []) for e in local_hits
        )

        return {
            "email_hash":      email_hash,
            "breach_count":    total_breaches,
            "breaches":        hibp_hits[:5],
            "has_password_leak": has_password,
            "action_required": "force_password_reset" if has_password else ("notify_user" if total_breaches else "none"),
            "local_hits":      len(local_hits),
        }

    async def _query_hibp(self, email: str) -> List[Dict]:
        if not self.hibp_key:
            return []
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(
                    f"{self.HIBP_API}/breachedaccount/{email}",
                    params={"truncateResponse": "false"},
                    headers={
                        "hibp-api-key":  self.hibp_key,
                        "user-agent":    "ThreatSense-SecurityMonitor/1.0",
                    },
                )
                if resp.status_code == 200:
                    return resp.json()
                elif resp.status_code == 404:
                    return []   # not found in any breach
        except Exception as e:
            logger.warning(f"HIBP lookup failed for {email[:4]}***: {e}")
        return []

    async def bulk_check(self, emails: List[str], db: AsyncSession) -> Dict:
        """Bulk check for periodic employee credential audits."""
        results  = {"exposed": 0, "clean": 0, "password_leak": 0, "details": []}
        for email in emails:
            result = await self.check_email(email, None, db)
            if result["breach_count"] > 0:
                results["exposed"] += 1
                if result["has_password_leak"]:
                    results["password_leak"] += 1
                results["details"].append({"email": email[:3] + "***", **result})
            else:
                results["clean"] += 1
        return results


# ── STIX 2.1 Parser ───────────────────────────────────────────────────────────

class STIXParser:
    """Parses STIX 2.1 bundles from FS-ISAC / MISP into IOCEntry format."""

    def parse_bundle(self, bundle: Dict) -> List[Dict]:
        iocs = []
        for obj in bundle.get("objects", []):
            if obj.get("type") == "indicator":
                pattern = obj.get("pattern", "")
                ioc_type, value = self._extract_from_pattern(pattern)
                if ioc_type and value:
                    iocs.append({
                        "type":       ioc_type,
                        "value":      value,
                        "confidence": obj.get("confidence", 50) / 100,
                        "severity":   "high" if (obj.get("confidence", 50) > 70) else "medium",
                        "tags":       [l["name"] for l in obj.get("labels", [])],
                        "mitre_ttps": [r["dest_ref"] for r in obj.get("external_references", []) if "mitre" in r.get("source_name","")],
                        "tlp":        self._extract_tlp(obj),
                        "expiry_days":30,
                    })
        return iocs

    def _extract_from_pattern(self, pattern: str) -> Tuple[str, str]:
        patterns = {
            r"\[ipv4-addr:value\s*=\s*'([^']+)'\]":   "ip",
            r"\[domain-name:value\s*=\s*'([^']+)'\]": "domain",
            r"\[url:value\s*=\s*'([^']+)'\]":          "url",
            r"\[file:hashes\.MD5\s*=\s*'([^']+)'\]":  "hash_md5",
            r"\[file:hashes\.'SHA-256'\s*=\s*'([^']+)'\]": "hash_sha256",
        }
        import re
        for pat, ioc_type in patterns.items():
            m = re.search(pat, pattern)
            if m:
                return ioc_type, m.group(1)
        return None, None

    def _extract_tlp(self, obj: Dict) -> str:
        for marking in obj.get("object_marking_refs", []):
            if "white"  in marking: return "WHITE"
            if "green"  in marking: return "GREEN"
            if "amber"  in marking: return "AMBER"
            if "red"    in marking: return "RED"
        return "GREEN"
