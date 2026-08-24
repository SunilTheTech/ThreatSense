"""Initial migration — all ThreatSense tables

Revision ID: 001_initial
Revises:
Create Date: 2024-01-01 00:00:00.000000
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision   = "001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ── users ──────────────────────────────────────────────────────────────
    op.create_table("users",
        sa.Column("id",              sa.String(),    primary_key=True),
        sa.Column("username",        sa.String(128), nullable=False, unique=True),
        sa.Column("email",           sa.String(255), nullable=False, unique=True),
        sa.Column("hashed_password", sa.String(255), nullable=False),
        sa.Column("full_name",       sa.String(255)),
        sa.Column("department",      sa.String(128)),
        sa.Column("role",            sa.String(64),  server_default="analyst"),
        sa.Column("is_active",       sa.Boolean(),   server_default="true"),
        sa.Column("risk_score",      sa.Float(),     server_default="0.0"),
        sa.Column("created_at",      sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("updated_at",      sa.DateTime(timezone=True), onupdate=sa.text("now()")),
    )
    op.create_index("ix_users_username", "users", ["username"])
    op.create_index("ix_users_email",    "users", ["email"])

    # ── telemetry_events ───────────────────────────────────────────────────
    op.create_table("telemetry_events",
        sa.Column("id",             sa.String(),  primary_key=True),
        sa.Column("source_ip",      sa.String(45)),
        sa.Column("destination_ip", sa.String(45)),
        sa.Column("user_id",        sa.String(),  sa.ForeignKey("users.id"), nullable=True),
        sa.Column("hostname",       sa.String(255)),
        sa.Column("event_type",     sa.String(64)),
        sa.Column("severity",       sa.String(16)),
        sa.Column("payload",        postgresql.JSON()),
        sa.Column("geo_location",   postgresql.JSON()),
        sa.Column("user_agent",     sa.String(512)),
        sa.Column("process_name",   sa.String(255)),
        sa.Column("bytes_sent",     sa.Integer(), server_default="0"),
        sa.Column("bytes_received", sa.Integer(), server_default="0"),
        sa.Column("anomaly_score",  sa.Float(),   server_default="0.0"),
        sa.Column("is_flagged",     sa.Boolean(), server_default="false"),
        sa.Column("timestamp",      sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )
    op.create_index("ix_telemetry_user_id",   "telemetry_events", ["user_id"])
    op.create_index("ix_telemetry_timestamp",  "telemetry_events", ["timestamp"])
    op.create_index("ix_telemetry_event_type", "telemetry_events", ["event_type"])
    op.create_index("ix_telemetry_source_ip",  "telemetry_events", ["source_ip"])

    # ── behaviour_profiles ─────────────────────────────────────────────────
    op.create_table("behaviour_profiles",
        sa.Column("id",                    sa.String(), primary_key=True),
        sa.Column("user_id",               sa.String(), sa.ForeignKey("users.id"), unique=True),
        sa.Column("avg_login_hour",        sa.Float()),
        sa.Column("typical_ips",           postgresql.JSON()),
        sa.Column("typical_countries",     postgresql.JSON()),
        sa.Column("avg_daily_events",      sa.Float()),
        sa.Column("avg_bytes_per_session", sa.Float()),
        sa.Column("common_processes",      postgresql.JSON()),
        sa.Column("access_patterns",       postgresql.JSON()),
        sa.Column("last_updated",          sa.DateTime(timezone=True)),
        sa.Column("created_at",            sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )

    # ── threat_events ──────────────────────────────────────────────────────
    op.create_table("threat_events",
        sa.Column("id",               sa.String(),  primary_key=True),
        sa.Column("user_id",          sa.String(),  sa.ForeignKey("users.id"), nullable=True),
        sa.Column("source_ip",        sa.String(45)),
        sa.Column("threat_type",      sa.String(64)),
        sa.Column("severity",         sa.String(16)),
        sa.Column("status",           sa.String(32), server_default="open"),
        sa.Column("confidence_score", sa.Float()),
        sa.Column("anomaly_score",    sa.Float()),
        sa.Column("description",      sa.Text()),
        sa.Column("raw_evidence",     postgresql.JSON()),
        sa.Column("ml_features",      postgresql.JSON()),
        sa.Column("mitre_technique",  sa.String(32)),
        sa.Column("remediation",      sa.Text()),
        sa.Column("assigned_to",      sa.String(255)),
        sa.Column("resolved_at",      sa.DateTime(timezone=True)),
        sa.Column("created_at",       sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )
    op.create_index("ix_threat_user_id",   "threat_events", ["user_id"])
    op.create_index("ix_threat_severity",  "threat_events", ["severity"])
    op.create_index("ix_threat_status",    "threat_events", ["status"])
    op.create_index("ix_threat_type",      "threat_events", ["threat_type"])
    op.create_index("ix_threat_created",   "threat_events", ["created_at"])

    # ── alert_rules ────────────────────────────────────────────────────────
    op.create_table("alert_rules",
        sa.Column("id",            sa.String(),  primary_key=True),
        sa.Column("name",          sa.String(255), nullable=False),
        sa.Column("description",   sa.Text()),
        sa.Column("condition",     postgresql.JSON()),
        sa.Column("severity",      sa.String(16)),
        sa.Column("is_active",     sa.Boolean(), server_default="true"),
        sa.Column("notify_email",  postgresql.JSON()),
        sa.Column("notify_slack",  sa.String(512)),
        sa.Column("trigger_count", sa.Integer(),  server_default="0"),
        sa.Column("created_by",    sa.String(255)),
        sa.Column("created_at",    sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )

    # ── fraud_events ───────────────────────────────────────────────────────
    op.create_table("fraud_events",
        sa.Column("id",                sa.String(),  primary_key=True),
        sa.Column("transaction_id",    sa.String(128)),
        sa.Column("user_id",           sa.String(),  sa.ForeignKey("users.id"), nullable=True),
        sa.Column("account_id",        sa.String(128)),
        sa.Column("card_bin",          sa.String(8)),
        sa.Column("card_last4",        sa.String(4)),
        sa.Column("fraud_type",        sa.String(64)),
        sa.Column("fraud_score",       sa.Float()),
        sa.Column("is_confirmed",      sa.Boolean(), server_default="false"),
        sa.Column("amount",            sa.Float()),
        sa.Column("currency",          sa.String(3)),
        sa.Column("merchant_id",       sa.String(128)),
        sa.Column("merchant_category", sa.String(64)),
        sa.Column("device_id",         sa.String(256)),
        sa.Column("device_fingerprint",postgresql.JSON()),
        sa.Column("ip_address",        sa.String(45)),
        sa.Column("geo_location",      postgresql.JSON()),
        sa.Column("velocity_data",     postgresql.JSON()),
        sa.Column("ml_features",       postgresql.JSON()),
        sa.Column("rule_triggers",     postgresql.JSON()),
        sa.Column("decision",          sa.String(16)),
        sa.Column("response_ms",       sa.Integer()),
        sa.Column("created_at",        sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )
    op.create_index("ix_fraud_account",  "fraud_events", ["account_id"])
    op.create_index("ix_fraud_created",  "fraud_events", ["created_at"])

    # ── device_profiles ────────────────────────────────────────────────────
    op.create_table("device_profiles",
        sa.Column("id",                sa.String(),  primary_key=True),
        sa.Column("device_id",         sa.String(256), unique=True),
        sa.Column("user_id",           sa.String(),  sa.ForeignKey("users.id"), nullable=True),
        sa.Column("tls_fingerprint",   sa.String(256)),
        sa.Column("canvas_hash",       sa.String(64)),
        sa.Column("user_agent_hash",   sa.String(64)),
        sa.Column("screen_resolution", sa.String(32)),
        sa.Column("timezone",          sa.String(64)),
        sa.Column("language",          sa.String(16)),
        sa.Column("is_trusted",        sa.Boolean(), server_default="false"),
        sa.Column("risk_score",        sa.Float(),   server_default="0.0"),
        sa.Column("seen_count",        sa.Integer(), server_default="1"),
        sa.Column("raw_signals",       postgresql.JSON()),
        sa.Column("first_seen",        sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("last_seen",         sa.DateTime(timezone=True)),
    )
    op.create_index("ix_device_id", "device_profiles", ["device_id"])

    # ── transactions ───────────────────────────────────────────────────────
    op.create_table("transactions",
        sa.Column("id",                 sa.String(),  primary_key=True),
        sa.Column("txn_reference",      sa.String(128), unique=True),
        sa.Column("sender_account",     sa.String(64)),
        sa.Column("receiver_account",   sa.String(64)),
        sa.Column("sender_bank_ifsc",   sa.String(16)),
        sa.Column("receiver_bank_ifsc", sa.String(16)),
        sa.Column("amount",             sa.Float(), nullable=False),
        sa.Column("currency",           sa.String(3), server_default="INR"),
        sa.Column("channel",            sa.String(32)),
        sa.Column("purpose_code",       sa.String(8)),
        sa.Column("narration",          sa.String(512)),
        sa.Column("geo_location",       postgresql.JSON()),
        sa.Column("device_id",          sa.String(256)),
        sa.Column("aml_score",          sa.Float(), server_default="0.0"),
        sa.Column("typologies_matched", postgresql.JSON()),
        sa.Column("is_flagged",         sa.Boolean(), server_default="false"),
        sa.Column("is_ctr_eligible",    sa.Boolean(), server_default="false"),
        sa.Column("created_at",         sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )
    op.create_index("ix_txn_sender",   "transactions", ["sender_account",   "created_at"])
    op.create_index("ix_txn_receiver", "transactions", ["receiver_account",  "created_at"])
    op.create_index("ix_txn_ref",      "transactions", ["txn_reference"])

    # ── aml_cases ──────────────────────────────────────────────────────────
    op.create_table("aml_cases",
        sa.Column("id",              sa.String(),  primary_key=True),
        sa.Column("case_number",     sa.String(32), unique=True),
        sa.Column("subject_account", sa.String(64)),
        sa.Column("subject_name",    sa.String(255)),
        sa.Column("status",          sa.String(32), server_default="open"),
        sa.Column("typologies",      postgresql.JSON()),
        sa.Column("total_amount",    sa.Float()),
        sa.Column("transaction_ids", postgresql.JSON()),
        sa.Column("sar_reference",   sa.String(64)),
        sa.Column("sar_filed_at",    sa.DateTime(timezone=True)),
        sa.Column("assigned_to",     sa.String(128)),
        sa.Column("notes",           sa.Text()),
        sa.Column("evidence",        postgresql.JSON()),
        sa.Column("created_at",      sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("updated_at",      sa.DateTime(timezone=True)),
    )

    # ── watchlist_entries ──────────────────────────────────────────────────
    op.create_table("watchlist_entries",
        sa.Column("id",           sa.String(),  primary_key=True),
        sa.Column("list_source",  sa.String(32)),
        sa.Column("entity_type",  sa.String(32)),
        sa.Column("full_name",    sa.String(512)),
        sa.Column("aliases",      postgresql.JSON()),
        sa.Column("date_of_birth",sa.String(32)),
        sa.Column("nationality",  sa.String(64)),
        sa.Column("identifiers",  postgresql.JSON()),
        sa.Column("programs",     postgresql.JSON()),
        sa.Column("is_pep",       sa.Boolean(), server_default="false"),
        sa.Column("is_active",    sa.Boolean(), server_default="true"),
        sa.Column("source_url",   sa.String(512)),
        sa.Column("listed_at",    sa.DateTime(timezone=True)),
        sa.Column("updated_at",   sa.DateTime(timezone=True)),
    )
    op.create_index("ix_watchlist_name", "watchlist_entries", ["full_name"])

    # ── customer_risk_ratings ──────────────────────────────────────────────
    op.create_table("customer_risk_ratings",
        sa.Column("id",                   sa.String(),  primary_key=True),
        sa.Column("customer_id",          sa.String(128), unique=True),
        sa.Column("customer_name",        sa.String(255)),
        sa.Column("risk_tier",            sa.String(16)),
        sa.Column("overall_score",        sa.Float(), server_default="0.0"),
        sa.Column("kyc_score",            sa.Float(), server_default="0.0"),
        sa.Column("transaction_score",    sa.Float(), server_default="0.0"),
        sa.Column("geography_score",      sa.Float(), server_default="0.0"),
        sa.Column("behaviour_score",      sa.Float(), server_default="0.0"),
        sa.Column("edd_required",         sa.Boolean(), server_default="false"),
        sa.Column("edd_reason",           sa.Text()),
        sa.Column("next_review_date",     sa.DateTime(timezone=True)),
        sa.Column("last_reviewed_by",     sa.String(128)),
        sa.Column("review_notes",         sa.Text()),
        sa.Column("created_at",           sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("updated_at",           sa.DateTime(timezone=True)),
    )

    # ── immutable_audit_logs ───────────────────────────────────────────────
    op.create_table("immutable_audit_logs",
        sa.Column("id",            sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("event_id",      sa.String(),  unique=True),
        sa.Column("actor_id",      sa.String(128)),
        sa.Column("actor_type",    sa.String(32)),
        sa.Column("action",        sa.String(128)),
        sa.Column("resource_type", sa.String(64)),
        sa.Column("resource_id",   sa.String(256)),
        sa.Column("outcome",       sa.String(16)),
        sa.Column("ip_address",    sa.String(45)),
        sa.Column("user_agent",    sa.String(512)),
        sa.Column("payload_hash",  sa.String(64)),
        sa.Column("chain_hash",    sa.String(64)),
        sa.Column("pci_controls",  postgresql.JSON()),
        sa.Column("timestamp",     sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )
    op.create_index("ix_audit_actor",     "immutable_audit_logs", ["actor_id", "timestamp"])
    op.create_index("ix_audit_action",    "immutable_audit_logs", ["action"])
    op.create_index("ix_audit_timestamp", "immutable_audit_logs", ["timestamp"])

    # ── compliance_reports ─────────────────────────────────────────────────
    op.create_table("compliance_reports",
        sa.Column("id",           sa.String(), primary_key=True),
        sa.Column("report_type",  sa.String(64)),
        sa.Column("period_start", sa.DateTime(timezone=True)),
        sa.Column("period_end",   sa.DateTime(timezone=True)),
        sa.Column("status",       sa.String(32)),
        sa.Column("score",        sa.Float()),
        sa.Column("gaps",         postgresql.JSON()),
        sa.Column("evidence_refs",postgresql.JSON()),
        sa.Column("submitted_to", sa.String(128)),
        sa.Column("submitted_at", sa.DateTime(timezone=True)),
        sa.Column("created_by",   sa.String(128)),
        sa.Column("created_at",   sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )

    # ── data_subject_requests ──────────────────────────────────────────────
    op.create_table("data_subject_requests",
        sa.Column("id",            sa.String(), primary_key=True),
        sa.Column("request_type",  sa.String(32)),
        sa.Column("subject_id",    sa.String(128)),
        sa.Column("subject_email", sa.String(255)),
        sa.Column("status",        sa.String(32), server_default="pending"),
        sa.Column("due_by",        sa.DateTime(timezone=True)),
        sa.Column("completed_at",  sa.DateTime(timezone=True)),
        sa.Column("response_data", postgresql.JSON()),
        sa.Column("created_at",    sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )

    # ── auth_events ────────────────────────────────────────────────────────
    op.create_table("auth_events",
        sa.Column("id",             sa.String(), primary_key=True),
        sa.Column("user_id",        sa.String(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("event_type",     sa.String(32)),
        sa.Column("mfa_method",     sa.String(32)),
        sa.Column("risk_score",     sa.Float()),
        sa.Column("step_up_reason", sa.String(256)),
        sa.Column("device_id",      sa.String(256)),
        sa.Column("ip_address",     sa.String(45)),
        sa.Column("geo_location",   postgresql.JSON()),
        sa.Column("success",        sa.Boolean()),
        sa.Column("failure_reason", sa.String(256)),
        sa.Column("session_id",     sa.String(256)),
        sa.Column("created_at",     sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )
    op.create_index("ix_auth_user_id",   "auth_events", ["user_id"])
    op.create_index("ix_auth_created",   "auth_events", ["created_at"])

    # ── api_abuse_events ───────────────────────────────────────────────────
    op.create_table("api_abuse_events",
        sa.Column("id",              sa.String(), primary_key=True),
        sa.Column("api_key_id",      sa.String(128)),
        sa.Column("client_id",       sa.String(128)),
        sa.Column("endpoint",        sa.String(512)),
        sa.Column("method",          sa.String(8)),
        sa.Column("abuse_type",      sa.String(64)),
        sa.Column("abuse_score",     sa.Float()),
        sa.Column("request_count",   sa.Integer()),
        sa.Column("time_window_s",   sa.Integer()),
        sa.Column("is_bot",          sa.Boolean(), server_default="false"),
        sa.Column("bot_confidence",  sa.Float()),
        sa.Column("tls_fingerprint", sa.String(256)),
        sa.Column("ip_address",      sa.String(45)),
        sa.Column("action_taken",    sa.String(32)),
        sa.Column("created_at",      sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )

    # ── ioc_entries ────────────────────────────────────────────────────────
    op.create_table("ioc_entries",
        sa.Column("id",          sa.String(), primary_key=True),
        sa.Column("ioc_type",    sa.String(32)),
        sa.Column("value",       sa.String(512)),
        sa.Column("source",      sa.String(64)),
        sa.Column("tlp_level",   sa.String(8)),
        sa.Column("confidence",  sa.Float()),
        sa.Column("severity",    sa.String(16)),
        sa.Column("tags",        postgresql.JSON()),
        sa.Column("mitre_ttps",  postgresql.JSON()),
        sa.Column("first_seen",  sa.DateTime(timezone=True)),
        sa.Column("last_seen",   sa.DateTime(timezone=True)),
        sa.Column("expiry",      sa.DateTime(timezone=True)),
        sa.Column("is_active",   sa.Boolean(), server_default="true"),
        sa.Column("hit_count",   sa.Integer(), server_default="0"),
        sa.Column("created_at",  sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )
    op.create_index("ix_ioc_type_value", "ioc_entries", ["ioc_type", "value"])
    op.create_index("ix_ioc_active",     "ioc_entries", ["is_active"])

    # ── credential_exposures ───────────────────────────────────────────────
    op.create_table("credential_exposures",
        sa.Column("id",           sa.String(), primary_key=True),
        sa.Column("email_hash",   sa.String(64)),
        sa.Column("source",       sa.String(128)),
        sa.Column("breach_date",  sa.DateTime(timezone=True)),
        sa.Column("data_classes", postgresql.JSON()),
        sa.Column("is_notified",  sa.Boolean(), server_default="false"),
        sa.Column("notified_at",  sa.DateTime(timezone=True)),
        sa.Column("user_id",      sa.String(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("created_at",   sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )
    op.create_index("ix_cred_email_hash", "credential_exposures", ["email_hash"])

    # ── incidents ──────────────────────────────────────────────────────────
    op.create_table("incidents",
        sa.Column("id",                  sa.String(), primary_key=True),
        sa.Column("incident_number",     sa.String(32), unique=True),
        sa.Column("title",               sa.String(512)),
        sa.Column("description",         sa.Text()),
        sa.Column("status",              sa.String(32), server_default="new"),
        sa.Column("severity",            sa.String(16)),
        sa.Column("threat_ids",          postgresql.JSON()),
        sa.Column("affected_systems",    postgresql.JSON()),
        sa.Column("affected_users",      postgresql.JSON()),
        sa.Column("containment_actions", postgresql.JSON()),
        sa.Column("timeline",            postgresql.JSON()),
        sa.Column("evidence_paths",      postgresql.JSON()),
        sa.Column("root_cause",          sa.Text()),
        sa.Column("exec_summary",        sa.Text()),
        sa.Column("cert_in_ref",         sa.String(64)),
        sa.Column("rbi_ref",             sa.String(64)),
        sa.Column("assigned_to",         sa.String(128)),
        sa.Column("detected_at",         sa.DateTime(timezone=True)),
        sa.Column("contained_at",        sa.DateTime(timezone=True)),
        sa.Column("resolved_at",         sa.DateTime(timezone=True)),
        sa.Column("created_at",          sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("updated_at",          sa.DateTime(timezone=True)),
    )
    op.create_index("ix_incident_status",   "incidents", ["status"])
    op.create_index("ix_incident_severity", "incidents", ["severity"])
    op.create_index("ix_incident_created",  "incidents", ["created_at"])

    # ── playbook_executions ────────────────────────────────────────────────
    op.create_table("playbook_executions",
        sa.Column("id",            sa.String(), primary_key=True),
        sa.Column("incident_id",   sa.String(), sa.ForeignKey("incidents.id")),
        sa.Column("playbook_name", sa.String(128)),
        sa.Column("trigger",       sa.String(64)),
        sa.Column("steps_total",   sa.Integer()),
        sa.Column("steps_done",    sa.Integer(), server_default="0"),
        sa.Column("status",        sa.String(32)),
        sa.Column("step_log",      postgresql.JSON()),
        sa.Column("started_at",    sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("completed_at",  sa.DateTime(timezone=True)),
    )


def downgrade() -> None:
    for table in [
        "playbook_executions", "incidents", "credential_exposures",
        "ioc_entries", "api_abuse_events", "auth_events",
        "data_subject_requests", "compliance_reports", "immutable_audit_logs",
        "customer_risk_ratings", "watchlist_entries", "aml_cases",
        "transactions", "device_profiles", "fraud_events",
        "alert_rules", "threat_events", "behaviour_profiles",
        "telemetry_events", "users",
    ]:
        op.drop_table(table)
