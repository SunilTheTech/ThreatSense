"""
ThreatSense — Core Configuration
All settings for original threat detection + 8 banking/fintech modules.
"""
from pydantic_settings import BaseSettings
from typing import List, Optional
import secrets


class Settings(BaseSettings):
    # ── App ──────────────────────────────────────────────────────────────────
    APP_NAME: str = "ThreatSense"
    APP_ENV: str = "development"
    SECRET_KEY: str = secrets.token_urlsafe(32)
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24
    ALGORITHM: str = "HS256"
    DEBUG: bool = False
    ALLOWED_ORIGINS: List[str] = ["http://localhost:3000", "http://localhost:5173"]
    ALLOWED_HOSTS: List[str] = ["*"]

    # ── Database ──────────────────────────────────────────────────────────────
    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/threatsense"
    DATABASE_POOL_SIZE: int = 20
    DATABASE_MAX_OVERFLOW: int = 10

    # ── Redis ─────────────────────────────────────────────────────────────────
    REDIS_URL: str = "redis://localhost:6379/0"
    CACHE_TTL_SECONDS: int = 300
    CELERY_BROKER_URL: str = "redis://localhost:6379/1"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/2"

    # ── InfluxDB (time-series) ────────────────────────────────────────────────
    INFLUXDB_URL: str = "http://localhost:8086"
    INFLUXDB_TOKEN: str = "my-super-secret-token"
    INFLUXDB_ORG: str = "threatsense"
    INFLUXDB_BUCKET: str = "telemetry"

    # ── Kafka ─────────────────────────────────────────────────────────────────
    KAFKA_BOOTSTRAP_SERVERS: str = "localhost:9092"
    KAFKA_TELEMETRY_TOPIC: str = "telemetry.raw"
    KAFKA_ALERTS_TOPIC: str = "alerts.detected"
    KAFKA_GROUP_ID: str = "threatsense-consumer"

    # ── ML ────────────────────────────────────────────────────────────────────
    MODEL_PATH: str = "ml/models/threat_detector.pkl"
    LSTM_MODEL_PATH: str = "ml/models/lstm_sequence.pt"
    ANOMALY_THRESHOLD: float = 0.75
    BEHAVIOUR_WINDOW_SECONDS: int = 300
    MIN_EVENTS_FOR_ANALYSIS: int = 10

    # ── SIEM Integrations ─────────────────────────────────────────────────────
    SPLUNK_HEC_URL: Optional[str] = None
    SPLUNK_HEC_TOKEN: Optional[str] = None
    SPLUNK_INDEX: str = "threatsense"
    QRADAR_HOST: Optional[str] = None
    QRADAR_TOKEN: Optional[str] = None
    SENTINEL_WORKSPACE_ID: Optional[str] = None
    SENTINEL_WORKSPACE_KEY: Optional[str] = None
    XSOAR_WEBHOOK_URL: Optional[str] = None

    # ── Threat Intelligence APIs ──────────────────────────────────────────────
    VIRUSTOTAL_API_KEY: Optional[str] = None
    ABUSEIPDB_API_KEY: Optional[str] = None
    SHODAN_API_KEY: Optional[str] = None
    HIBP_API_KEY: Optional[str] = None

    # ── Banking Integrations ──────────────────────────────────────────────────
    WAF_API_URL: Optional[str] = None
    WAF_API_KEY: Optional[str] = None
    IAM_API_URL: Optional[str] = None
    IAM_API_KEY: Optional[str] = None
    EDR_API_URL: Optional[str] = None
    EDR_API_KEY: Optional[str] = None
    CORE_BANKING_API_URL: Optional[str] = None
    CORE_BANKING_API_KEY: Optional[str] = None

    # ── AML / Compliance ──────────────────────────────────────────────────────
    FIU_IND_GOAML_URL: Optional[str] = None
    FIU_IND_TOKEN: Optional[str] = None
    CERT_IN_REPORT_URL: str = "https://incident.cert-in.org.in/api/report"
    RBI_REPORT_URL: str = "https://rbicrims.rbi.org.in/api/report"
    CTR_THRESHOLD_INR: float = 1_000_000
    DATA_LOCALISATION_REGIONS: List[str] = ["ap-south-1", "ap-south-2"]

    # ── Alerts / Notifications ────────────────────────────────────────────────
    SMTP_HOST: Optional[str] = None
    SMTP_PORT: int = 587
    SMTP_USER: Optional[str] = None
    SMTP_PASSWORD: Optional[str] = None
    ALERT_EMAIL_FROM: str = "alerts@threatsense.io"
    SLACK_WEBHOOK_URL: Optional[str] = None

    # ── Observability ─────────────────────────────────────────────────────────
    PROMETHEUS_ENABLED: bool = True
    LOG_LEVEL: str = "INFO"

    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()
