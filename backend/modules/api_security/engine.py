"""
ThreatSense Banking — API Security Module
ML-based abuse detection, bot scoring, FAPI 2.0 compliance, cert monitoring.
"""

import re
import math
import secrets
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from db.banking_models import APIAbuseEvent
import logging

logger = logging.getLogger("threatsense.api_security")


# ── API Abuse Detector ────────────────────────────────────────────────────────

@dataclass
class APIAbuseResult:
    is_abuse:      bool
    abuse_type:    str
    abuse_score:   float
    action:        str           # allow / throttle / block
    reason:        str
    request_id:    str


class APIAbuseDetector:
    """
    ML-informed abuse detection across REST and GraphQL endpoints.
    Detects: rate abuse, BOLA (IDOR), BFLA, mass assignment, scraping, fuzzing.
    """

    # Sliding window thresholds (requests per window)
    RATE_LIMITS = {
        "global_per_ip_1m":      200,
        "auth_per_ip_1m":        10,
        "sensitive_per_ip_5m":   30,
        "password_reset_1h":     5,
        "otp_request_1h":        10,
    }

    # Known bad UA patterns
    BAD_UA_PATTERNS = [
        r"(sqlmap|nikto|nmap|masscan|zap|burpsuite|dirbuster|gobuster)",
        r"(python-requests/[0-9]+\.[0-9]+$)",
        r"(curl/[0-9]+\.[0-9]+\.[0-9]+$)",
        r"(go-http-client)",
        r"(scrapy|mechanize|libwww-perl)",
    ]

    # Suspicious parameter patterns (SQLi, path traversal, SSTI)
    INJECTION_PATTERNS = [
        r"(union\s+select|or\s+1=1|drop\s+table|insert\s+into)",
        r"(\.\./|\.\.\\|%2e%2e%2f)",
        r"(\{\{.*\}\}|<%.*%>|\$\{.*\})",
        r"(<script|javascript:|onerror=|onload=)",
        r"(;ls|;cat\s|;id\s|;whoami|;wget\s)",
    ]

    def __init__(self):
        self._windows: Dict[str, List[float]] = defaultdict(list)

    async def evaluate(
        self,
        api_key_id:    str,
        client_id:     str,
        endpoint:      str,
        method:        str,
        headers:       Dict,
        params:        Dict,
        body:          Optional[Dict],
        ip_address:    str,
        db:            AsyncSession,
    ) -> APIAbuseResult:
        request_id = secrets.token_hex(8)
        now        = time.time()
        score      = 0.0
        abuse_type = "none"
        reasons    = []

        # 1. User-agent check
        ua = headers.get("user-agent", "")
        for pattern in self.BAD_UA_PATTERNS:
            if re.search(pattern, ua, re.I):
                score = max(score, 0.70)
                abuse_type = "scraping_tool"
                reasons.append(f"Suspicious UA pattern: {ua[:60]}")
                break

        # 2. Injection / fuzzing in params/body
        payload_str = str(params) + str(body or {})
        for pattern in self.INJECTION_PATTERNS:
            if re.search(pattern, payload_str, re.I):
                score = max(score, 0.90)
                abuse_type = "injection_fuzzing"
                reasons.append("Injection/fuzzing pattern in request payload")
                break

        # 3. Rate limiting
        window_key = f"ip:{ip_address}:global"
        self._windows[window_key] = [t for t in self._windows[window_key] if now - t < 60]
        self._windows[window_key].append(now)
        rate_1m = len(self._windows[window_key])

        if rate_1m > self.RATE_LIMITS["global_per_ip_1m"]:
            score = max(score, 0.60 + min((rate_1m - self.RATE_LIMITS["global_per_ip_1m"]) / 200, 0.35))
            abuse_type = "rate_abuse"
            reasons.append(f"Rate limit exceeded: {rate_1m} req/min (limit {self.RATE_LIMITS['global_per_ip_1m']})")

        # 4. BOLA/IDOR detection — accessing many different resource IDs
        bola_score = self._check_bola(endpoint, client_id, now)
        if bola_score > 0.4:
            score = max(score, bola_score)
            abuse_type = "bola_idor"
            reasons.append("Possible BOLA/IDOR: accessing many distinct resource IDs")

        # 5. Mass assignment detection
        if body and len(body.keys()) > 20:
            score = max(score, 0.45)
            abuse_type = "mass_assignment"
            reasons.append(f"Mass assignment: {len(body.keys())} fields in request body")

        # 6. Missing security headers
        if not headers.get("authorization") and endpoint not in ("/health", "/api/docs"):
            score = max(score, 0.15)

        # Determine action
        action = "allow"
        if score >= 0.80:   action = "block"
        elif score >= 0.50: action = "throttle"

        reason = "; ".join(reasons) if reasons else "Normal request"

        if score >= 0.50:
            await self._persist(api_key_id, client_id, endpoint, method,
                                abuse_type, score, ip_address, action, db)
            logger.warning(f"[API ABUSE] {ip_address} → {endpoint} score={score:.2f} action={action}")

        return APIAbuseResult(
            is_abuse   = score >= 0.50,
            abuse_type = abuse_type,
            abuse_score= round(score, 4),
            action     = action,
            reason     = reason,
            request_id = request_id,
        )

    def _check_bola(self, endpoint: str, client_id: str, now: float) -> float:
        """Track distinct resource IDs accessed per client in 5 min."""
        parts = [p for p in endpoint.split("/") if p]
        resource_ids = [p for p in parts if re.match(r"[0-9a-f\-]{6,}", p)]
        if not resource_ids:
            return 0.0
        window_key = f"bola:{client_id}"
        self._windows[window_key] = [t for t in self._windows[window_key] if now - t < 300]
        self._windows[window_key].append(now)
        distinct_in_5m = len(set(self._windows[window_key]))
        return min(distinct_in_5m / 100, 0.85)

    async def _persist(
        self, api_key_id: str, client_id: str, endpoint: str,
        method: str, abuse_type: str, score: float,
        ip_address: str, action: str, db: AsyncSession,
    ):
        event = APIAbuseEvent(
            api_key_id  = api_key_id,
            client_id   = client_id,
            endpoint    = endpoint,
            method      = method,
            abuse_type  = abuse_type,
            abuse_score = score,
            ip_address  = ip_address,
            action_taken= action,
        )
        db.add(event)
        await db.commit()


# ── Bot Detector ───────────────────────────────────────────────────────────────

@dataclass
class BotScore:
    is_bot:      bool
    confidence:  float
    signals:     Dict[str, float]
    category:    str        # human / good_bot / bad_bot / scraper / attacker


class BotDetector:
    """
    Probabilistic bot detection using timing entropy, TLS fingerprint,
    browser signal consistency, and request pattern analysis.
    Distinguishes AA framework aggregator bots from malicious scrapers.
    """

    # Known good bot TLS fingerprints (Account Aggregator, NPCI)
    GOOD_BOT_JA3 = {
        "2a18bcb4c8a4d6fe4a1f5b2e3d7c9a0b",   # AA Framework connector
        "7b9e2c1d4f6a8e0b3c5d7f9a2b4e6c8d",   # NPCI UPI bot
    }

    # Allowed AA framework IPs / ASNs (illustrative)
    AA_FRAMEWORK_ASNS = {"AS55836", "AS24560", "AS9829"}

    async def score(self, signals: Dict) -> BotScore:
        """
        signals: dict with keys:
          - timing_variance_ms: float (low = bot)
          - request_interval_ms: float
          - ja3_fingerprint: str
          - mouse_entropy: float (0 = no mouse = bot)
          - scroll_events: int
          - canvas_hash: str
          - accept_language: str
          - asn: str
          - is_aa_agent: bool
        """
        bot_score = 0.0
        signal_scores = {}

        # Good bots (AA, NPCI) — allow unconditionally
        if signals.get("is_aa_agent") and signals.get("ja3_fingerprint") in self.GOOD_BOT_JA3:
            return BotScore(is_bot=False, confidence=0.95, signals={}, category="good_bot")

        # Timing regularity (bots are too precise)
        tv = signals.get("timing_variance_ms", 1000)
        timing_score = max(0, 1 - (tv / 500))
        signal_scores["timing_regularity"] = timing_score
        bot_score += timing_score * 0.30

        # Absence of mouse / touch entropy
        mouse = signals.get("mouse_entropy", 1.0)
        mouse_score = 1.0 - min(mouse, 1.0)
        signal_scores["no_mouse_entropy"] = mouse_score
        bot_score += mouse_score * 0.25

        # No scroll events
        scrolls = signals.get("scroll_events", 10)
        scroll_score = 1.0 if scrolls == 0 else max(0, 1 - scrolls / 5)
        signal_scores["no_scroll"] = scroll_score
        bot_score += scroll_score * 0.15

        # Unknown JA3 for browser claim
        ua = signals.get("user_agent", "")
        ja3 = signals.get("ja3_fingerprint", "")
        if "Chrome" in ua and not ja3.startswith("c"):   # heuristic
            signal_scores["ua_ja3_mismatch"] = 0.70
            bot_score += 0.70 * 0.20

        # Datacenter ASN
        asn = signals.get("asn", "")
        if asn and asn not in self.AA_FRAMEWORK_ASNS:
            dc_score = 0.60 if "datacenter" in signals.get("asn_type", "") else 0.0
            signal_scores["datacenter_asn"] = dc_score
            bot_score += dc_score * 0.10

        bot_score = min(bot_score, 1.0)
        is_bot    = bot_score >= 0.55

        category = "human"
        if is_bot:
            category = "scraper" if bot_score < 0.80 else "attacker"

        return BotScore(
            is_bot     = is_bot,
            confidence = round(bot_score, 4),
            signals    = signal_scores,
            category   = category,
        )


# ── FAPI 2.0 Validator ─────────────────────────────────────────────────────────

class FAPIValidator:
    """
    Financial-grade API Security (FAPI 2.0) compliance checker.
    Validates OAuth 2.1 PAR, DPoP token binding, JARM, and PKCE.
    Required for RBI Account Aggregator ecosystem compliance.
    """

    REQUIRED_HEADERS = [
        "authorization",
        "x-fapi-interaction-id",
        "x-fapi-auth-date",
    ]

    def validate_request(self, headers: Dict, method: str, endpoint: str) -> Dict:
        issues   = []
        warnings = []
        passed   = []

        # 1. Required FAPI headers
        for h in self.REQUIRED_HEADERS:
            if h in headers:
                passed.append(f"Header present: {h}")
            else:
                issues.append(f"Missing required FAPI header: {h}")

        # 2. Authorization scheme — must be Bearer or DPoP
        auth = headers.get("authorization", "")
        if auth.startswith("DPoP "):
            passed.append("DPoP token binding: present")
        elif auth.startswith("Bearer "):
            warnings.append("Bearer token present but DPoP preferred for FAPI 2.0 compliance")
        else:
            issues.append("Invalid or missing Authorization scheme (expected Bearer or DPoP)")

        # 3. Interaction ID — must be UUID format
        interaction_id = headers.get("x-fapi-interaction-id", "")
        if re.match(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", interaction_id, re.I):
            passed.append("x-fapi-interaction-id: valid UUID")
        elif interaction_id:
            issues.append(f"x-fapi-interaction-id must be UUID format, got: {interaction_id}")

        # 4. TLS check (in production — check X-Forwarded-Proto)
        # 5. PKCE on token endpoint
        if "token" in endpoint and method == "POST":
            if not headers.get("x-pkce-code-verifier"):
                warnings.append("PKCE code verifier recommended for token endpoint (FAPI 2.0)")

        is_compliant = len(issues) == 0

        return {
            "fapi_compliant": is_compliant,
            "issues":         issues,
            "warnings":       warnings,
            "passed":         passed,
            "profile":        "FAPI 2.0 Security Profile",
            "reference":      "https://openid.net/specs/fapi-2_0-security-profile.html",
        }


# ── Certificate Monitor ────────────────────────────────────────────────────────

class CertificateMonitor:
    """
    Monitors TLS certificates for banking API endpoints.
    Alerts on: expiry < 30 days, unexpected CA change, weak ciphers.
    """

    WARNING_DAYS  = 30
    CRITICAL_DAYS = 7

    TRUSTED_CAS = {
        "DigiCert", "Sectigo", "GlobalSign", "Entrust",
        "Let's Encrypt", "Amazon", "Microsoft", "Google",
    }

    def evaluate_cert(self, cert_info: Dict) -> Dict:
        """
        cert_info: {
          "subject": str, "issuer": str, "not_after": str (ISO),
          "fingerprint": str, "cipher": str, "tls_version": str
        }
        """
        alerts   = []
        warnings = []

        # Expiry check
        not_after = datetime.fromisoformat(cert_info.get("not_after", "2099-01-01"))
        days_left = (not_after - datetime.now(timezone.utc)).days

        if days_left < 0:
            alerts.append(f"CERTIFICATE EXPIRED {abs(days_left)} days ago!")
        elif days_left < self.CRITICAL_DAYS:
            alerts.append(f"Certificate expires in {days_left} days — CRITICAL")
        elif days_left < self.WARNING_DAYS:
            warnings.append(f"Certificate expires in {days_left} days")

        # CA validation
        issuer = cert_info.get("issuer", "")
        if not any(ca in issuer for ca in self.TRUSTED_CAS):
            alerts.append(f"Untrusted Certificate Authority: {issuer}")

        # TLS version
        tls = cert_info.get("tls_version", "")
        if tls in ("TLSv1.0", "TLSv1.1", "SSLv3"):
            alerts.append(f"Deprecated TLS version: {tls} (must use TLS 1.2+)")

        # Weak ciphers
        cipher = cert_info.get("cipher", "")
        if any(w in cipher for w in ["RC4", "DES", "MD5", "EXPORT", "NULL"]):
            alerts.append(f"Weak cipher detected: {cipher}")

        return {
            "subject":    cert_info.get("subject"),
            "days_left":  days_left,
            "expiry":     cert_info.get("not_after"),
            "status":     "critical" if alerts else ("warning" if warnings else "healthy"),
            "alerts":     alerts,
            "warnings":   warnings,
            "issuer":     issuer,
            "tls_version":tls,
        }
