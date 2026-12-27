"""SQLAlchemy ORM Schema enforcing 3 strictly isolated data layers:
1. raw_*  : Append-only immutable evidence layer (Merkle SHA-256 hash chain)
2. ai_*   : AI-derived intelligence layer (always linked back to raw_* evidence)
3. inv_*  : Investigator governance overlay (approvals, corrections, audit log)
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Generator, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    event,
    select,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from .config import get_settings
from .crypto_vault import compute_chained_hash


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


GENESIS_HASH = "0" * 64


class Base(DeclarativeBase):
    pass


# =============================================================================
# CORE CASE & ACCOUNT REGISTRY
# =============================================================================

class Case(Base):
    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_reference: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(200))
    suspected_category: Mapped[str] = mapped_column(String(120), default="Unknown / Pending Analysis")
    background_info: Mapped[str] = mapped_column(Text, default="")
    prior_references: Mapped[str] = mapped_column(Text, default="")
    target_hints_json: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    is_lab_sandbox: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(40), default="PENDING_APPROVAL")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ConnectedAccount(Base):
    __tablename__ = "connected_accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    platform: Mapped[str] = mapped_column(String(40), index=True)  # telegram|whatsapp|messenger|instagram|x|ecommerce
    account_identifier: Mapped[str] = mapped_column(String(200), index=True)
    display_name: Mapped[str] = mapped_column(String(200), default="")
    integration_status: Mapped[str] = mapped_column(String(40), default="PENDING_APPROVAL")
    # CONNECTED | RESTRICTED | PENDING_APPROVAL | ERROR
    encrypted_credentials: Mapped[str] = mapped_column(Text, default="")
    capabilities_json: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    status_reason: Mapped[str] = mapped_column(Text, default="")
    last_checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Conversation(Base):
    __tablename__ = "conversations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    platform: Mapped[str] = mapped_column(String(40), index=True)
    external_conversation_id: Mapped[str] = mapped_column(String(200), index=True)
    suspect_account_id: Mapped[str] = mapped_column(String(200), index=True)
    suspect_display_name: Mapped[str] = mapped_column(String(200), default="")
    connected_account_ref: Mapped[str] = mapped_column(String(200), default="")
    website_url: Mapped[str] = mapped_column(Text, default="")
    is_lab_sandbox: Mapped[bool] = mapped_column(Boolean, default=False)

    # Status: PENDING_APPROVAL | ACTIVE | PAUSED | COMPLETED | FAILED
    status: Mapped[str] = mapped_column(String(40), default="PENDING_APPROVAL", index=True)
    autonomy_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    engagement_objective: Mapped[str] = mapped_column(Text, default="")
    permitted_scope: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    persona: Mapped[str] = mapped_column(String(80), default="cautious_citizen")
    language: Mapped[str] = mapped_column(String(40), default="auto")  # auto|en|ta|tanglish|hi
    max_turns: Mapped[int] = mapped_column(Integer, default=15)
    ai_turns_taken: Mapped[int] = mapped_column(Integer, default=0)
    approved_by: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    escalation_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


# =============================================================================
# LAYER 1: IMMUTABLE RAW EVIDENCE (raw_*) — APPEND-ONLY + MERKLE SHA-256
# =============================================================================

class RawMessage(Base):
    __tablename__ = "raw_messages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    conversation_id: Mapped[int] = mapped_column(ForeignKey("conversations.id"), index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    platform: Mapped[str] = mapped_column(String(40), index=True)
    direction: Mapped[str] = mapped_column(String(20))  # INCOMING | OUTGOING
    sender_origin: Mapped[str] = mapped_column(String(30))  # SUSPECT | AI_AGENT | INVESTIGATOR | SYSTEM
    external_message_id: Mapped[str] = mapped_column(String(200), default="")
    body: Mapped[str] = mapped_column(Text)
    attachments_json: Mapped[list] = mapped_column(JSON, default=list)
    platform_metadata_json: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    delivery_status: Mapped[str] = mapped_column(String(40), default="RECORDED")  # RECORDED|SENT|FAILED|BLOCKED
    error_detail: Mapped[str] = mapped_column(Text, default="")
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    prev_hash: Mapped[str] = mapped_column(String(64), default=GENESIS_HASH)
    record_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)


class RawWebSnapshot(Base):
    __tablename__ = "raw_web_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    conversation_id: Mapped[Optional[int]] = mapped_column(ForeignKey("conversations.id"), nullable=True, index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    url: Mapped[str] = mapped_column(Text)
    page_title: Mapped[str] = mapped_column(String(300), default="")
    detection_tier: Mapped[str] = mapped_column(String(60), default="TIER_1_DOM_A11Y")
    # TIER_1_DOM_A11Y | TIER_2_VLM_GROUNDING | TIER_3_SELF_HEAL_CACHE | BARRIER_STOPPED
    dom_digest: Mapped[str] = mapped_column(Text, default="")
    screenshot_path: Mapped[str] = mapped_column(Text, default="")
    screenshot_sha256: Mapped[str] = mapped_column(String(64), default="")
    detected_elements_json: Mapped[list] = mapped_column(JSON, default=list)
    passive_artifacts_json: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    barrier_detected: Mapped[str] = mapped_column(String(120), default="")
    layout_drift_detected: Mapped[bool] = mapped_column(Boolean, default=False)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    prev_hash: Mapped[str] = mapped_column(String(64), default=GENESIS_HASH)
    record_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)


class RawPlatformError(Base):
    __tablename__ = "raw_platform_errors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    platform: Mapped[str] = mapped_column(String(40), index=True)
    conversation_id: Mapped[Optional[int]] = mapped_column(ForeignKey("conversations.id"), nullable=True)
    error_code: Mapped[str] = mapped_column(String(80))
    error_message: Mapped[str] = mapped_column(Text)
    raw_payload_json: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# =============================================================================
# LAYER 2: AI-DERIVED INTELLIGENCE (ai_*) — TRACEABLE TO raw_*
# =============================================================================

class ExtractedIndicator(Base):
    __tablename__ = "ai_extracted_indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    conversation_id: Mapped[int] = mapped_column(ForeignKey("conversations.id"), index=True)
    raw_message_id: Mapped[Optional[int]] = mapped_column(ForeignKey("raw_messages.id"), nullable=True, index=True)
    platform: Mapped[str] = mapped_column(String(40), index=True)
    indicator_type: Mapped[str] = mapped_column(String(60), index=True)
    # name_alias | phone | email | social_handle | telegram_id | whatsapp_id | upi_id | bank_account | ifsc | crypto_wallet | url | domain | location | organization | product_scheme
    raw_value: Mapped[str] = mapped_column(Text)
    normalized_value: Mapped[str] = mapped_column(String(300), index=True)
    epistemic_class: Mapped[str] = mapped_column(String(40), default="DIRECTLY_OBSERVED")
    # DIRECTLY_OBSERVED | UNVERIFIED_CLAIM | AI_INFERENCE
    confidence: Mapped[float] = mapped_column(Float, default=0.9)
    span_start: Mapped[int] = mapped_column(Integer, default=-1)
    span_end: Mapped[int] = mapped_column(Integer, default=-1)
    source_excerpt: Mapped[str] = mapped_column(Text, default="")
    human_verification: Mapped[str] = mapped_column(String(30), default="PENDING")  # PENDING|ACCEPTED|REJECTED
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ContradictionFinding(Base):
    __tablename__ = "ai_contradictions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    conversation_id: Mapped[int] = mapped_column(ForeignKey("conversations.id"), index=True)
    attribute: Mapped[str] = mapped_column(String(80))
    first_value: Mapped[str] = mapped_column(Text)
    first_message_id: Mapped[Optional[int]] = mapped_column(ForeignKey("raw_messages.id"), nullable=True)
    conflicting_value: Mapped[str] = mapped_column(Text)
    conflicting_message_id: Mapped[Optional[int]] = mapped_column(ForeignKey("raw_messages.id"), nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default="MEDIUM")
    explanation: Mapped[str] = mapped_column(Text)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CorrelationEdge(Base):
    __tablename__ = "ai_correlation_edges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    source_conversation_id: Mapped[int] = mapped_column(ForeignKey("conversations.id"), index=True)
    target_conversation_id: Mapped[int] = mapped_column(ForeignKey("conversations.id"), index=True)
    source_case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    target_case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    match_tier: Mapped[str] = mapped_column(String(40), index=True)
    # TIER_1_EXACT_HARD_ID | TIER_2_QUASI_ID | TIER_3_BEHAVIOURAL_MO
    shared_indicator_type: Mapped[str] = mapped_column(String(60))
    shared_indicator_value: Mapped[str] = mapped_column(String(300), index=True)
    composite_score: Mapped[float] = mapped_column(Float, default=0.0)
    rationale: Mapped[str] = mapped_column(Text)
    evidence_refs_json: Mapped[list] = mapped_column(JSON, default=list)
    attribution_notice: Mapped[str] = mapped_column(
        Text,
        default="Investigative lead indicating possible shared infrastructure or MO — NOT conclusive proof of common individual.",
    )
    human_verification: Mapped[str] = mapped_column(String(30), default="PENDING")  # PENDING|ACCEPTED|REJECTED
    reviewed_by: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AccountProfile(Base):
    __tablename__ = "ai_account_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    conversation_id: Mapped[int] = mapped_column(ForeignKey("conversations.id"), unique=True, index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    platform: Mapped[str] = mapped_column(String(40))
    suspect_account_id: Mapped[str] = mapped_column(String(200))
    suggested_fraud_category: Mapped[str] = mapped_column(String(120), default="Insufficient Evidence")
    mo_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    mo_phase: Mapped[str] = mapped_column(String(80), default="INITIAL_CONTACT")
    behavioural_findings_json: Mapped[list] = mapped_column(JSON, default=list)
    disclosed_identity_json: Mapped[list] = mapped_column(JSON, default=list)
    financial_identifiers_json: Mapped[list] = mapped_column(JSON, default=list)
    contact_identifiers_json: Mapped[list] = mapped_column(JSON, default=list)
    associated_urls_json: Mapped[list] = mapped_column(JSON, default=list)
    unresolved_questions_json: Mapped[list] = mapped_column(JSON, default=list)
    recommended_followup_json: Mapped[list] = mapped_column(JSON, default=list)
    summary_text: Mapped[str] = mapped_column(Text, default="")
    human_verification: Mapped[str] = mapped_column(String(30), default="PENDING")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AgentTrace(Base):
    __tablename__ = "ai_agent_traces"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    conversation_id: Mapped[int] = mapped_column(ForeignKey("conversations.id"), index=True)
    agent_name: Mapped[str] = mapped_column(String(80))
    action: Mapped[str] = mapped_column(String(120))
    reasoning_summary: Mapped[str] = mapped_column(Text)
    decision_payload_json: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# =============================================================================
# LAYER 3: INVESTIGATOR GOVERNANCE OVERLAY (inv_*)
# =============================================================================

class IndicatorCorrection(Base):
    __tablename__ = "inv_indicator_corrections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    indicator_id: Mapped[int] = mapped_column(ForeignKey("ai_extracted_indicators.id"), index=True)
    corrected_value: Mapped[str] = mapped_column(Text)
    corrected_type: Mapped[str] = mapped_column(String(60))
    verification_status: Mapped[str] = mapped_column(String(30))  # ACCEPTED|REJECTED
    officer_id: Mapped[str] = mapped_column(String(120))
    remarks: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class InvestigatorRemark(Base):
    __tablename__ = "inv_remarks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    conversation_id: Mapped[Optional[int]] = mapped_column(ForeignKey("conversations.id"), nullable=True)
    officer_id: Mapped[str] = mapped_column(String(120))
    remark: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "inv_audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    actor: Mapped[str] = mapped_column(String(120), index=True)  # agent:<name> | officer:<id> | system
    action: Mapped[str] = mapped_column(String(120), index=True)
    entity_type: Mapped[str] = mapped_column(String(60))
    entity_id: Mapped[str] = mapped_column(String(80))
    details_json: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


# =============================================================================
# ENGINE, SESSION & FORENSIC HELPERS
# =============================================================================

settings = get_settings()
_is_sqlite = settings.DATABASE_URL.startswith("sqlite")
engine = create_engine(
    settings.DATABASE_URL,
    connect_args={"check_same_thread": False} if _is_sqlite else {},
    pool_pre_ping=True,
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


if _is_sqlite:
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.close()


def init_db() -> None:
    Base.metadata.create_all(bind=engine)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _iso_utc(dt: datetime) -> str:
    """Normalize datetimes identically across SQLite (naive) and PostgreSQL (aware)."""
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None).isoformat()
    return dt.isoformat()


def append_raw_message(
    db: Session,
    *,
    conversation_id: int,
    case_id: int,
    platform: str,
    direction: str,
    sender_origin: str,
    body: str,
    external_message_id: str = "",
    attachments: Optional[list] = None,
    platform_metadata: Optional[Dict[str, Any]] = None,
    delivery_status: str = "RECORDED",
    error_detail: str = "",
) -> RawMessage:
    """Append an immutable raw message sealed onto the Merkle SHA-256 chain."""
    last = db.execute(select(RawMessage).order_by(RawMessage.id.desc()).limit(1)).scalar_one_or_none()
    prev_hash = last.record_hash if last else GENESIS_HASH
    recorded_at = utcnow().replace(tzinfo=None)
    attachments_list = attachments or []
    meta = platform_metadata or {}

    payload = {
        "conversation_id": conversation_id,
        "case_id": case_id,
        "platform": platform,
        "direction": direction,
        "sender_origin": sender_origin,
        "external_message_id": external_message_id,
        "body": body,
        "attachments": attachments_list,
        "delivery_status": delivery_status,
        "recorded_at": _iso_utc(recorded_at),
    }
    rec_hash = compute_chained_hash(prev_hash, payload)

    msg = RawMessage(
        conversation_id=conversation_id,
        case_id=case_id,
        platform=platform,
        direction=direction,
        sender_origin=sender_origin,
        external_message_id=external_message_id,
        body=body,
        attachments_json=attachments_list,
        platform_metadata_json=meta,
        delivery_status=delivery_status,
        error_detail=error_detail,
        recorded_at=recorded_at,
        prev_hash=prev_hash,
        record_hash=rec_hash,
    )
    db.add(msg)
    db.flush()
    return msg


def verify_raw_message_chain(db: Session) -> Dict[str, Any]:
    """Verify full Merkle SHA-256 integrity across raw_messages."""
    rows = db.execute(select(RawMessage).order_by(RawMessage.id.asc())).scalars().all()
    prev_hash = GENESIS_HASH
    for row in rows:
        if row.prev_hash != prev_hash:
            return {
                "valid": False,
                "total_records": len(rows),
                "broken_at_id": row.id,
                "reason": "prev_hash mismatch (possible deletion or reordering)",
                "root_hash": prev_hash,
            }
        payload = {
            "conversation_id": row.conversation_id,
            "case_id": row.case_id,
            "platform": row.platform,
            "direction": row.direction,
            "sender_origin": row.sender_origin,
            "external_message_id": row.external_message_id,
            "body": row.body,
            "attachments": row.attachments_json or [],
            "delivery_status": row.delivery_status,
            "recorded_at": _iso_utc(row.recorded_at),
        }
        expected = compute_chained_hash(prev_hash, payload)
        if expected != row.record_hash:
            return {
                "valid": False,
                "total_records": len(rows),
                "broken_at_id": row.id,
                "reason": "record_hash mismatch (possible tampering of raw message content)",
                "root_hash": prev_hash,
            }
        prev_hash = row.record_hash

    return {
        "valid": True,
        "total_records": len(rows),
        "broken_at_id": None,
        "reason": "All raw evidence hashes match sequentially from genesis.",
        "root_hash": prev_hash,
    }


def log_audit(
    db: Session,
    actor: str,
    action: str,
    entity_type: str,
    entity_id: Any,
    details: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    entry = AuditLog(
        actor=actor,
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id),
        details_json=details or {},
    )
    db.add(entry)
    db.flush()
    return entry
