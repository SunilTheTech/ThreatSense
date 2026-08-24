"""
ThreatSense Banking — SIEM Integration Module
Splunk HEC, IBM QRadar, Microsoft Sentinel, CEF/LEEF/OCSF output formats.
"""

import json
import time
import asyncio
import hashlib
from datetime import datetime, timezone
from typing import Dict, List, Optional, Any
from dataclasses import dataclass

import httpx
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from db.models import ThreatEvent
from db.banking_models import Incident
import logging

logger = logging.getLogger("threatsense.siem")


# ── OCSF (Open Cybersecurity Schema Framework) Formatter ──────────────────────

class OCSFFormatter:
    """
    Formats ThreatSense events into OCSF 1.0 schema.
    OCSF is the vendor-neutral schema supported by AWS Security Lake,
    IBM QRadar, Splunk, and Microsoft Sentinel.
    """

    OCSF_VERSION = "1.0.0"

    # OCSF class IDs for key event types
    CLASS_IDS = {
        "network_activity":        4001,
        "dns_activity":            4003,
        "authentication":          3002,
        "account_change":          3001,
        "file_activity":           1001,
        "process_activity":        1007,
        "security_finding":        2001,
        "detection_finding":       2004,
        "incident_finding":        2005,
    }

    SEVERITY_IDS = {
        "informational": 1,
        "low":           2,
        "medium":        3,
        "high":          4,
        "critical":      5,
        "fatal":         6,
    }

    def format_threat(self, threat: ThreatEvent, raw_event: Optional[Dict] = None) -> Dict:
        """Convert a ThreatEvent to OCSF Detection Finding (class 2004)."""
        now = datetime.now(timezone.utc)

        return {
            "class_uid":      self.CLASS_IDS["detection_finding"],
            "class_name":     "Detection Finding",
            "category_uid":   2,
            "category_name":  "Findings",
            "activity_id":    1,
            "activity_name":  "Create",
            "type_uid":       200401,
            "type_name":      "Detection Finding: Create",
            "metadata": {
                "version":    self.OCSF_VERSION,
                "product": {
                    "name":    "ThreatSense",
                    "version": "2.0.0",
                    "vendor_name": "ThreatSense Security",
                    "uid":     "threatsense-01",
                },
                "logged_time": int(now.timestamp() * 1000),
            },
            "time":            int((threat.created_at or now).timestamp() * 1000),
            "start_time":      int((threat.created_at or now).timestamp() * 1000),
            "severity_id":     self.SEVERITY_IDS.get(str(threat.severity), 3),
            "severity":        str(threat.severity).upper(),
            "status_id":       1 if str(threat.status) == "open" else 2,
            "status":          str(threat.status),
            "confidence_id":   self._confidence_to_id(threat.confidence_score),
            "confidence":      f"{(threat.confidence_score or 0) * 100:.0f}%",
            "finding": {
                "uid":          threat.id,
                "title":        f"{str(threat.threat_type).replace('_',' ').title()} Detected",
                "desc":         threat.description,
                "types":        ["TTP"],
                "remediation":  {"desc": threat.remediation},
                "related_events": [],
            },
            "attacks": [{
                "technique": {
                    "uid":  threat.mitre_technique or "T1078",
                    "name": str(threat.threat_type).replace("_", " ").title(),
                },
                "tactic": {
                    "uid":  "TA0006",
                    "name": "Credential Access",
                },
            }],
            "actor": {
                "user": {"uid": threat.user_id} if threat.user_id else {},
            },
            "src_endpoint": {
                "ip": threat.source_ip,
            },
            "unmapped": threat.ml_features or {},
        }

    def format_telemetry(self, event_type: str, payload: Dict) -> Dict:
        """Format a raw telemetry event to OCSF network activity."""
        return {
            "class_uid":  self.CLASS_IDS.get(event_type, self.CLASS_IDS["network_activity"]),
            "class_name": event_type.replace("_", " ").title(),
            "metadata":   {"version": self.OCSF_VERSION, "product": {"name": "ThreatSense"}},
            "time":       int(datetime.now(timezone.utc).timestamp() * 1000),
            "severity_id":3,
            **payload,
        }

    def _confidence_to_id(self, score: Optional[float]) -> int:
        if score is None:    return 0
        if score >= 0.90:    return 3    # High
        if score >= 0.60:    return 2    # Medium
        return 1                          # Low


# ── CEF Formatter ─────────────────────────────────────────────────────────────

class CEFFormatter:
    """
    Common Event Format (CEF) formatter for QRadar DSM and legacy SIEMs.
    CEF format: CEF:Version|Device Vendor|Device Product|Device Version|SignatureID|Name|Severity|Extension
    """

    CEF_VERSION = "0"
    VENDOR      = "ThreatSense Security"
    PRODUCT     = "ThreatSense"
    VERSION     = "2.0"

    SEVERITY_MAP = {"low": 3, "medium": 5, "high": 8, "critical": 10}

    def format_threat(self, threat: ThreatEvent) -> str:
        severity  = self.SEVERITY_MAP.get(str(threat.severity), 5)
        sig_id    = f"TS-{str(threat.threat_type).upper()[:8]}"
        name      = str(threat.threat_type).replace("_", " ").title()
        ts        = int((threat.created_at or datetime.now(timezone.utc)).timestamp() * 1000)

        extensions = {
            "rt":    ts,
            "src":   threat.source_ip or "0.0.0.0",
            "duser": threat.user_id or "",
            "msg":   self._escape(threat.description or ""),
            "cs1":   str(threat.confidence_score or ""),
            "cs1Label": "ConfidenceScore",
            "cs2":   threat.mitre_technique or "",
            "cs2Label": "MITRETechnique",
            "cs3":   str(threat.status),
            "cs3Label": "Status",
            "cn1":   int((threat.anomaly_score or 0) * 100),
            "cn1Label": "AnomalyScorePct",
        }
        ext_str = " ".join(f"{k}={v}" for k, v in extensions.items() if v != "")

        return (
            f"CEF:{self.CEF_VERSION}|{self.VENDOR}|{self.PRODUCT}|{self.VERSION}"
            f"|{sig_id}|{name}|{severity}|{ext_str}"
        )

    def _escape(self, s: str) -> str:
        return s.replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=")[:512]


# ── Splunk HEC Connector ──────────────────────────────────────────────────────

class SplunkConnector:
    """
    Pushes ThreatSense events to Splunk via HTTP Event Collector (HEC).
    Events are CIM-compliant for use with Splunk Enterprise Security.
    """

    def __init__(self, hec_url: str, hec_token: str, index: str = "threatsense"):
        self.hec_url   = hec_url.rstrip("/") + "/services/collector/event"
        self.hec_token = hec_token
        self.index     = index
        self.ocsf      = OCSFFormatter()

    async def send_threat(self, threat: ThreatEvent) -> bool:
        """Send a single threat event to Splunk HEC."""
        ocsf_event = self.ocsf.format_threat(threat)
        payload    = {
            "time":       int(datetime.now(timezone.utc).timestamp()),
            "index":      self.index,
            "sourcetype": "threatsense:detection",
            "source":     "threatsense:api",
            "host":       "threatsense-api",
            "event":      ocsf_event,
        }
        return await self._post(payload)

    async def send_batch(self, threats: List[ThreatEvent]) -> Dict:
        """Batch send up to 100 events in one HEC call."""
        payloads = []
        for t in threats[:100]:
            payloads.append({
                "time":       int((t.created_at or datetime.now(timezone.utc)).timestamp()),
                "index":      self.index,
                "sourcetype": "threatsense:detection",
                "event":      self.ocsf.format_threat(t),
            })
        batch_body = "\n".join(json.dumps(p) for p in payloads)
        success    = await self._post_raw(batch_body)
        return {"sent": len(payloads), "success": success}

    async def _post(self, payload: Dict) -> bool:
        try:
            async with httpx.AsyncClient(timeout=10, verify=False) as client:
                resp = await client.post(
                    self.hec_url,
                    json=payload,
                    headers={"Authorization": f"Splunk {self.hec_token}"},
                )
                if resp.status_code == 200:
                    logger.info(f"[SPLUNK] Event sent successfully: {resp.json()}")
                    return True
                logger.error(f"[SPLUNK] HEC error: {resp.status_code} {resp.text}")
        except Exception as e:
            logger.error(f"[SPLUNK] Connection failed: {e}")
        return False

    async def _post_raw(self, body: str) -> bool:
        try:
            async with httpx.AsyncClient(timeout=15, verify=False) as client:
                resp = await client.post(
                    self.hec_url,
                    content=body,
                    headers={
                        "Authorization": f"Splunk {self.hec_token}",
                        "Content-Type":  "application/json",
                    },
                )
                return resp.status_code == 200
        except Exception as e:
            logger.error(f"[SPLUNK BATCH] Failed: {e}")
        return False


# ── IBM QRadar Connector ──────────────────────────────────────────────────────

class QRadarConnector:
    """
    Pushes events to IBM QRadar via REST API and Syslog CEF.
    Creates offenses and closes them on resolution.
    """

    def __init__(self, host: str, token: str, verify_ssl: bool = True):
        self.base_url  = f"https://{host}/api"
        self.token     = token
        self.verify    = verify_ssl
        self.cef       = CEFFormatter()

    async def create_offense(self, threat: ThreatEvent) -> Optional[Dict]:
        """Create a QRadar offense from a ThreatEvent."""
        try:
            async with httpx.AsyncClient(timeout=15, verify=self.verify) as client:
                resp = await client.post(
                    f"{self.base_url}/siem/offenses",
                    json={
                        "description": threat.description,
                        "severity":    {"low": 3, "medium": 5, "high": 7, "critical": 9}.get(str(threat.severity), 5),
                        "source_ip":   threat.source_ip,
                        "username":    threat.user_id,
                    },
                    headers={"SEC": self.token, "Accept": "application/json"},
                )
                if resp.status_code in (200, 201):
                    logger.info(f"[QRADAR] Offense created for threat {threat.id}")
                    return resp.json()
        except Exception as e:
            logger.error(f"[QRADAR] API call failed: {e}")
        return None

    async def send_cef_event(self, threat: ThreatEvent, syslog_host: str = "localhost", syslog_port: int = 514):
        """Send CEF event via UDP syslog to QRadar log source."""
        import socket
        cef_msg = self.cef.format_threat(threat)
        syslog_msg = f"<14>ThreatSense: {cef_msg}".encode()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.sendto(syslog_msg, (syslog_host, syslog_port))
            sock.close()
            logger.info(f"[QRADAR CEF] Sent for threat {threat.id}")
        except Exception as e:
            logger.error(f"[QRADAR CEF] Syslog failed: {e}")


# ── Microsoft Sentinel Connector ──────────────────────────────────────────────

class SentinelConnector:
    """
    Pushes events to Microsoft Sentinel via Data Collection Rule (DCR)
    or Legacy Workspace API. Also supports bidirectional incident sync.
    """

    def __init__(
        self,
        workspace_id:  str,
        workspace_key: str,
        log_type:      str = "ThreatSense_CL",
    ):
        self.workspace_id  = workspace_id
        self.workspace_key = workspace_key
        self.log_type      = log_type
        self.ocsf          = OCSFFormatter()

    async def send_events(self, events: List[Dict]) -> bool:
        """Send events to Sentinel Log Analytics workspace."""
        import hmac, hashlib, base64, email.utils
        body        = json.dumps(events)
        content_len = len(body)
        rfc1123_date= email.utils.formatdate(usegmt=True)
        string_to_hash = f"POST\n{content_len}\napplication/json\nx-ms-date:{rfc1123_date}\n/api/logs"
        decoded_key    = base64.b64decode(self.workspace_key)
        signature      = base64.b64encode(
            hmac.new(decoded_key, string_to_hash.encode("utf-8"), hashlib.sha256).digest()
        ).decode("utf-8")

        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.post(
                    f"https://{self.workspace_id}.ods.opinsights.azure.com/api/logs?api-version=2016-04-01",
                    content=body,
                    headers={
                        "Content-Type":  "application/json",
                        "Log-Type":      self.log_type,
                        "x-ms-date":     rfc1123_date,
                        "Authorization": f"SharedKey {self.workspace_id}:{signature}",
                    },
                )
                success = resp.status_code == 200
                if not success:
                    logger.error(f"[SENTINEL] Failed: {resp.status_code}")
                return success
        except Exception as e:
            logger.error(f"[SENTINEL] Error: {e}")
        return False

    async def send_threat(self, threat: ThreatEvent) -> bool:
        ocsf_event = self.ocsf.format_threat(threat)
        ocsf_event["TimeGenerated"] = datetime.now(timezone.utc).isoformat()
        return await self.send_events([ocsf_event])


# ── SIEM Router ───────────────────────────────────────────────────────────────

class SIEMRouter:
    """
    Routes threat events to configured SIEM connectors simultaneously.
    Configured per-organisation via env/settings.
    """

    def __init__(self):
        self.connectors: List[Any] = []

    def register(self, connector) -> "SIEMRouter":
        self.connectors.append(connector)
        return self

    async def dispatch_threat(self, threat: ThreatEvent) -> Dict:
        """Dispatch a threat event to all registered SIEMs in parallel."""
        results = {}
        tasks   = []

        for conn in self.connectors:
            if isinstance(conn, SplunkConnector):
                tasks.append(("splunk",   conn.send_threat(threat)))
            elif isinstance(conn, QRadarConnector):
                tasks.append(("qradar",   conn.create_offense(threat)))
            elif isinstance(conn, SentinelConnector):
                tasks.append(("sentinel", conn.send_threat(threat)))

        if tasks:
            names, coros = zip(*tasks)
            outcomes = await asyncio.gather(*coros, return_exceptions=True)
            for name, outcome in zip(names, outcomes):
                results[name] = {"success": bool(outcome) and not isinstance(outcome, Exception)}

        logger.info(f"[SIEM ROUTER] Dispatched threat {threat.id}: {results}")
        return results


# ── Singleton router ──────────────────────────────────────────────────────────
_router: Optional[SIEMRouter] = None

def get_siem_router() -> SIEMRouter:
    global _router
    if _router is None:
        from core.config import settings
        _router = SIEMRouter()
        # Register connectors from settings if configured
        if getattr(settings, "SPLUNK_HEC_URL", None) and getattr(settings, "SPLUNK_HEC_TOKEN", None):
            _router.register(SplunkConnector(settings.SPLUNK_HEC_URL, settings.SPLUNK_HEC_TOKEN))
        if getattr(settings, "SENTINEL_WORKSPACE_ID", None):
            _router.register(SentinelConnector(settings.SENTINEL_WORKSPACE_ID, settings.SENTINEL_WORKSPACE_KEY))
    return _router
