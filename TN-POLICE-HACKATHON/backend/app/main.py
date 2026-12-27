"""NETRA-HIVE FastAPI Application Server.

Serves:
- REST APIs for Cases, Conversations, Approvals, Investigator Controls, Correlations, Profiles, Audit Log, Forensic Exports
- Real Official Platform Webhooks (Telegram, WhatsApp, Messenger, Instagram)
- Adaptive E-Commerce Inspection & Interaction API
- Real-time WebSocket event stream for the SOC Command Center Dashboard
- Static Dashboard UI (`frontend/index.html`)
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from .adapters.registry import AdapterRegistry
from .agents.llm_client import LLMClient
from .agents.orchestrator import HiveOrchestrator
from .config import get_settings
from .crypto_vault import sha256_text
from .db import (
    AccountProfile,
    AgentTrace,
    AuditLog,
    Case,
    ContradictionFinding,
    Conversation,
    CorrelationEdge,
    ExtractedIndicator,
    IndicatorCorrection,
    InvestigatorRemark,
    RawMessage,
    RawPlatformError,
    RawWebSnapshot,
    SessionLocal,
    append_raw_message,
    get_db,
    init_db,
    log_audit,
    utcnow,
    verify_raw_message_chain,
)
from .reporting import (
    generate_csv_indicators,
    generate_evidence_zip,
    generate_pdf_report,
    generate_xlsx_workbook,
)
from .seed_lab import seed_lab_demo

settings = get_settings()
adapters = AdapterRegistry(settings)
llm_client = LLMClient(settings)
orchestrator = HiveOrchestrator(llm_client, adapters)


# --- WebSocket Connection Hub ---
class WSManager:
    def __init__(self) -> None:
        self.clients: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.clients.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self.clients.discard(ws)

    async def broadcast(self, event: str, payload: Dict[str, Any]) -> None:
        dead: List[WebSocket] = []
        for ws in self.clients:
            try:
                await ws.send_json({"event": event, "payload": payload})
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)


ws_hub = WSManager()
_poll_task: Optional[asyncio.Task] = None


async def _ingest_normalized_message(msg) -> None:
    """Persist an incoming live platform message and run the 7-agent Cognitive Hive."""
    db = SessionLocal()
    try:
        conv = db.execute(
            select(Conversation).where(
                Conversation.platform == msg.platform,
                Conversation.external_conversation_id == msg.external_conversation_id,
            )
        ).scalar_one_or_none()

        if not conv:
            # Attach to latest live case or auto-create an intake triage case awaiting officer approval
            case = db.execute(select(Case).where(Case.is_lab_sandbox.is_(False)).order_by(desc(Case.id))).scalar_one_or_none()
            if not case:
                case = Case(
                    case_reference=f"LIVE-INTAKE-{int(utcnow().timestamp())}",
                    title=f"Incoming {msg.platform.upper()} Lead — Pending Officer Assignment",
                    suspected_category="Pending Triage",
                    is_lab_sandbox=False,
                    status="PENDING_APPROVAL",
                )
                db.add(case)
                db.flush()
            conv = Conversation(
                case_id=case.id,
                platform=msg.platform,
                external_conversation_id=msg.external_conversation_id,
                suspect_account_id=msg.suspect_account_id,
                suspect_display_name=msg.suspect_display_name,
                is_lab_sandbox=False,
                status="PENDING_APPROVAL",  # Condition D.4: Initial engagement requires officer approval!
                autonomy_enabled=False,
                engagement_objective="Awaiting investigator boundary approval before autonomous replies begin.",
            )
            db.add(conv)
            db.flush()
            log_audit(db, f"webhook:{msg.platform}", "NEW_INCOMING_CONVERSATION", "conversation", conv.id)

        raw_msg = append_raw_message(
            db,
            conversation_id=conv.id,
            case_id=conv.case_id,
            platform=msg.platform,
            direction="INCOMING",
            sender_origin="SUSPECT",
            external_message_id=msg.external_message_id,
            body=msg.text,
            attachments=msg.attachments,
            platform_metadata=msg.raw_metadata,
        )
        result = await orchestrator.process_incoming_message(db, conv, raw_msg, dispatch_live=True)
        await ws_hub.broadcast("message_ingested", {"conversation_id": conv.id, "platform": conv.platform, "result": result})
    finally:
        db.close()


async def _telegram_polling_loop() -> None:
    while True:
        try:
            if settings.TELEGRAM_ENABLED and settings.TELEGRAM_BOT_TOKEN and settings.TELEGRAM_POLLING_ENABLED:
                incoming = await adapters.telegram.poll_updates()
                for msg in incoming:
                    await _ingest_normalized_message(msg)
        except Exception:
            pass
        await asyncio.sleep(3.0)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _poll_task
    init_db()
    if settings.TELEGRAM_ENABLED and settings.TELEGRAM_POLLING_ENABLED:
        _poll_task = asyncio.create_task(_telegram_polling_loop())
    yield
    if _poll_task:
        _poll_task.cancel()


app = FastAPI(
    title="NETRA-HIVE API",
    version="1.0.0",
    description="Agentic AI-Powered Interactive Honeypots for Cybercrime Suspect Identification & Profiling",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list + ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def require_officer(x_api_key: Optional[str] = Header(default=None)) -> str:
    """Lightweight API-key guard; override with OIDC/Keycloak in production."""
    if settings.APP_ENV == "production" and x_api_key != settings.INVESTIGATOR_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid investigator API key")
    return "officer:inspector_demo"


# --- Pydantic Request Schemas ---
class CaseCreate(BaseModel):
    case_reference: str
    title: str
    suspected_category: str = "Online Investment & Trading Fraud"
    background_info: str = ""
    prior_references: str = ""
    suspect_handle: str = ""
    phone_or_upi: str = ""
    website_url: str = ""
    platform: str = "telegram"
    is_lab_sandbox: bool = False


class ConversationCreate(BaseModel):
    case_id: int
    platform: str
    suspect_account_id: str
    suspect_display_name: str = ""
    external_conversation_id: str = ""
    website_url: str = ""
    engagement_objective: str = "Identify payment rails, contact channels and fraud claims safely."
    persona: str = "cautious_citizen"
    language: str = "auto"
    max_turns: int = Field(default=15, ge=1, le=50)
    is_lab_sandbox: bool = False


class ApprovalRequest(BaseModel):
    officer_id: str = "inspector_demo"
    engagement_objective: str = ""
    max_turns: Optional[int] = None
    persona: Optional[str] = None
    language: Optional[str] = None
    autonomy_enabled: bool = True


class ManualReplyRequest(BaseModel):
    officer_id: str = "inspector_demo"
    text: str


class SandboxMessageRequest(BaseModel):
    text: str


class IndicatorCorrectionRequest(BaseModel):
    corrected_value: str
    corrected_type: str
    verification_status: str  # ACCEPTED | REJECTED
    officer_id: str = "inspector_demo"
    remarks: str = ""


class EdgeDecisionRequest(BaseModel):
    decision: str  # ACCEPTED | REJECTED
    officer_id: str = "inspector_demo"


class RemarkRequest(BaseModel):
    case_id: int
    conversation_id: Optional[int] = None
    officer_id: str = "inspector_demo"
    remark: str


class EcommerceInspectRequest(BaseModel):
    case_id: int
    url: str
    conversation_id: Optional[int] = None
    message_to_send: str = ""


# =============================================================================
# HEALTH & PLATFORM CONNECTORS
# =============================================================================

@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "ai_processing_mode": settings.AI_PROCESSING_MODE,
        "llm_provider": settings.LLM_PROVIDER,
    }


@app.get("/api/platforms/status")
async def platforms_status():
    return {
        "platforms": await adapters.status_snapshot(),
        "ai_processing_mode": settings.AI_PROCESSING_MODE,
        "llm_provider": settings.LLM_PROVIDER,
    }


@app.websocket("/ws/events")
async def websocket_events(ws: WebSocket):
    await ws_hub.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_hub.disconnect(ws)


# =============================================================================
# OFFICIAL PLATFORM WEBHOOKS
# =============================================================================

@app.post("/webhooks/telegram")
async def telegram_webhook(request: Request):
    payload = await request.json()
    for msg in adapters.telegram.parse_webhook(payload):
        await _ingest_normalized_message(msg)
    return {"ok": True}


@app.get("/webhooks/whatsapp")
async def whatsapp_verify(
    mode: str = Query(alias="hub.mode", default=""),
    token: str = Query(alias="hub.verify_token", default=""),
    challenge: str = Query(alias="hub.challenge", default=""),
):
    if mode == "subscribe" and token == settings.WHATSAPP_VERIFY_TOKEN:
        return PlainTextResponse(challenge)
    raise HTTPException(status_code=403, detail="Webhook verify token mismatch")


@app.post("/webhooks/whatsapp")
async def whatsapp_webhook(request: Request):
    payload = await request.json()
    for msg in adapters.whatsapp.parse_webhook(payload):
        await _ingest_normalized_message(msg)
    return {"status": "received"}


@app.get("/webhooks/messenger")
async def messenger_verify(
    mode: str = Query(alias="hub.mode", default=""),
    token: str = Query(alias="hub.verify_token", default=""),
    challenge: str = Query(alias="hub.challenge", default=""),
):
    if mode == "subscribe" and token == settings.MESSENGER_VERIFY_TOKEN:
        return PlainTextResponse(challenge)
    raise HTTPException(status_code=403, detail="Webhook verify token mismatch")


@app.post("/webhooks/messenger")
async def messenger_webhook(request: Request):
    payload = await request.json()
    for msg in adapters.messenger.parse_webhook(payload):
        await _ingest_normalized_message(msg)
    return {"status": "received"}


@app.get("/webhooks/instagram")
async def instagram_verify(
    mode: str = Query(alias="hub.mode", default=""),
    token: str = Query(alias="hub.verify_token", default=""),
    challenge: str = Query(alias="hub.challenge", default=""),
):
    if mode == "subscribe" and token == settings.INSTAGRAM_VERIFY_TOKEN:
        return PlainTextResponse(challenge)
    raise HTTPException(status_code=403, detail="Webhook verify token mismatch")


@app.post("/webhooks/instagram")
async def instagram_webhook(request: Request):
    payload = await request.json()
    for msg in adapters.instagram.parse_webhook(payload):
        await _ingest_normalized_message(msg)
    return {"status": "received"}


# =============================================================================
# CASES, CONVERSATIONS & INVESTIGATOR CONTROLS
# =============================================================================

@app.post("/api/lab/seed")
async def lab_seed(db: Session = Depends(get_db)):
    return await seed_lab_demo(db, orchestrator)


@app.get("/api/cases")
def list_cases(db: Session = Depends(get_db)):
    rows = db.execute(select(Case).order_by(desc(Case.id))).scalars().all()
    return [
        {
            "id": c.id,
            "case_reference": c.case_reference,
            "title": c.title,
            "suspected_category": c.suspected_category,
            "background_info": c.background_info,
            "prior_references": c.prior_references,
            "target_hints": c.target_hints_json,
            "is_lab_sandbox": c.is_lab_sandbox,
            "status": c.status,
            "created_at": c.created_at.isoformat(),
        }
        for c in rows
    ]


@app.post("/api/cases")
def create_case(body: CaseCreate, db: Session = Depends(get_db), officer: str = Depends(require_officer)):
    existing = db.execute(select(Case).where(Case.case_reference == body.case_reference)).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail="Case reference already exists.")
    case = Case(
        case_reference=body.case_reference,
        title=body.title,
        suspected_category=body.suspected_category,
        background_info=body.background_info,
        prior_references=body.prior_references,
        target_hints_json={"suspect_handle": body.suspect_handle, "phone_or_upi": body.phone_or_upi, "website_url": body.website_url, "platform": body.platform},
        is_lab_sandbox=body.is_lab_sandbox,
        status="PENDING_APPROVAL",
    )
    db.add(case)
    db.flush()
    log_audit(db, officer, "CREATE_CASE", "case", case.id, {"ref": case.case_reference})
    db.commit()
    return {"id": case.id, "case_reference": case.case_reference, "status": case.status}


@app.get("/api/conversations")
def list_conversations(case_id: Optional[int] = None, db: Session = Depends(get_db)):
    stmt = select(Conversation).order_by(desc(Conversation.updated_at))
    if case_id is not None:
        stmt = stmt.where(Conversation.case_id == case_id)
    convs = db.execute(stmt).scalars().all()
    out = []
    for c in convs:
        profile = db.execute(select(AccountProfile).where(AccountProfile.conversation_id == c.id)).scalar_one_or_none()
        ind_count = len(db.execute(select(ExtractedIndicator.id).where(ExtractedIndicator.conversation_id == c.id)).all())
        out.append({
            "id": c.id,
            "case_id": c.case_id,
            "platform": c.platform,
            "external_conversation_id": c.external_conversation_id,
            "suspect_account_id": c.suspect_account_id,
            "suspect_display_name": c.suspect_display_name,
            "website_url": c.website_url,
            "is_lab_sandbox": c.is_lab_sandbox,
            "status": c.status,
            "autonomy_enabled": c.autonomy_enabled,
            "engagement_objective": c.engagement_objective,
            "persona": c.persona,
            "language": c.language,
            "max_turns": c.max_turns,
            "ai_turns_taken": c.ai_turns_taken,
            "approved_by": c.approved_by,
            "escalation_reason": c.escalation_reason,
            "suggested_mo": profile.suggested_fraud_category if profile else "Pending",
            "mo_phase": profile.mo_phase if profile else "INITIAL_CONTACT",
            "indicator_count": ind_count,
            "updated_at": c.updated_at.isoformat(),
        })
    return out


@app.post("/api/conversations")
def create_conversation(body: ConversationCreate, db: Session = Depends(get_db), officer: str = Depends(require_officer)):
    conv = Conversation(
        case_id=body.case_id,
        platform=body.platform.lower(),
        external_conversation_id=body.external_conversation_id or body.suspect_account_id,
        suspect_account_id=body.suspect_account_id,
        suspect_display_name=body.suspect_display_name or body.suspect_account_id,
        website_url=body.website_url,
        engagement_objective=body.engagement_objective,
        persona=body.persona,
        language=body.language,
        max_turns=body.max_turns,
        is_lab_sandbox=body.is_lab_sandbox,
        status="PENDING_APPROVAL",
        autonomy_enabled=False,
    )
    db.add(conv)
    db.flush()
    log_audit(db, officer, "CREATE_CONVERSATION", "conversation", conv.id, {"platform": conv.platform})
    db.commit()
    return {"id": conv.id, "status": conv.status}


@app.get("/api/conversations/{conversation_id}/detail")
def conversation_detail(conversation_id: int, db: Session = Depends(get_db)):
    conv = db.get(Conversation, conversation_id)
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")

    msgs = db.execute(select(RawMessage).where(RawMessage.conversation_id == conversation_id).order_by(RawMessage.id.asc())).scalars().all()
    inds = db.execute(select(ExtractedIndicator).where(ExtractedIndicator.conversation_id == conversation_id).order_by(ExtractedIndicator.id.asc())).scalars().all()
    contras = db.execute(select(ContradictionFinding).where(ContradictionFinding.conversation_id == conversation_id)).scalars().all()
    traces = db.execute(select(AgentTrace).where(AgentTrace.conversation_id == conversation_id).order_by(desc(AgentTrace.id)).limit(40)).scalars().all()
    profile = db.execute(select(AccountProfile).where(AccountProfile.conversation_id == conversation_id)).scalar_one_or_none()
    edges = db.execute(
        select(CorrelationEdge).where(
            (CorrelationEdge.source_conversation_id == conversation_id) | (CorrelationEdge.target_conversation_id == conversation_id)
        )
    ).scalars().all()
    snaps = db.execute(select(RawWebSnapshot).where(RawWebSnapshot.conversation_id == conversation_id).order_by(desc(RawWebSnapshot.id))).scalars().all()

    return {
        "conversation": {
            "id": conv.id,
            "case_id": conv.case_id,
            "platform": conv.platform,
            "suspect_account_id": conv.suspect_account_id,
            "suspect_display_name": conv.suspect_display_name,
            "website_url": conv.website_url,
            "is_lab_sandbox": conv.is_lab_sandbox,
            "status": conv.status,
            "autonomy_enabled": conv.autonomy_enabled,
            "engagement_objective": conv.engagement_objective,
            "persona": conv.persona,
            "language": conv.language,
            "max_turns": conv.max_turns,
            "ai_turns_taken": conv.ai_turns_taken,
            "approved_by": conv.approved_by,
            "escalation_reason": conv.escalation_reason,
        },
        "messages": [
            {
                "id": m.id,
                "direction": m.direction,
                "sender_origin": m.sender_origin,
                "body": m.body,
                "attachments": m.attachments_json,
                "delivery_status": m.delivery_status,
                "error_detail": m.error_detail,
                "recorded_at": m.recorded_at.isoformat(),
                "record_hash": m.record_hash,
            }
            for m in msgs
        ],
        "indicators": [
            {
                "id": i.id,
                "indicator_type": i.indicator_type,
                "raw_value": i.raw_value,
                "normalized_value": i.normalized_value,
                "epistemic_class": i.epistemic_class,
                "confidence": i.confidence,
                "raw_message_id": i.raw_message_id,
                "span_start": i.span_start,
                "span_end": i.span_end,
                "source_excerpt": i.source_excerpt,
                "human_verification": i.human_verification,
            }
            for i in inds
        ],
        "contradictions": [
            {
                "id": c.id,
                "attribute": c.attribute,
                "first_value": c.first_value,
                "conflicting_value": c.conflicting_value,
                "severity": c.severity,
                "explanation": c.explanation,
            }
            for c in contras
        ],
        "traces": [
            {
                "id": t.id,
                "agent_name": t.agent_name,
                "action": t.action,
                "reasoning_summary": t.reasoning_summary,
                "payload": t.decision_payload_json,
                "created_at": t.created_at.isoformat(),
            }
            for t in traces
        ],
        "profile": {
            "suggested_fraud_category": profile.suggested_fraud_category,
            "mo_confidence": profile.mo_confidence,
            "mo_phase": profile.mo_phase,
            "behavioural_findings": profile.behavioural_findings_json,
            "unresolved_questions": profile.unresolved_questions_json,
            "recommended_followup": profile.recommended_followup_json,
            "summary_text": profile.summary_text,
            "human_verification": profile.human_verification,
        } if profile else None,
        "correlations": [
            {
                "id": e.id,
                "source_conversation_id": e.source_conversation_id,
                "target_conversation_id": e.target_conversation_id,
                "match_tier": e.match_tier,
                "shared_indicator_type": e.shared_indicator_type,
                "shared_indicator_value": e.shared_indicator_value,
                "composite_score": e.composite_score,
                "rationale": e.rationale,
                "attribution_notice": e.attribution_notice,
                "human_verification": e.human_verification,
            }
            for e in edges
        ],
        "web_snapshots": [
            {
                "id": s.id,
                "url": s.url,
                "page_title": s.page_title,
                "detection_tier": s.detection_tier,
                "barrier_detected": s.barrier_detected,
                "layout_drift_detected": s.layout_drift_detected,
                "detected_elements": s.detected_elements_json,
                "passive_artifacts": s.passive_artifacts_json,
                "screenshot_sha256": s.screenshot_sha256,
                "captured_at": s.captured_at.isoformat(),
            }
            for s in snaps
        ],
    }


@app.post("/api/conversations/{conversation_id}/approve")
def approve_conversation(conversation_id: int, body: ApprovalRequest, db: Session = Depends(get_db)):
    conv = db.get(Conversation, conversation_id)
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    conv.status = "ACTIVE"
    conv.autonomy_enabled = body.autonomy_enabled
    if body.engagement_objective:
        conv.engagement_objective = body.engagement_objective
    if body.max_turns is not None:
        conv.max_turns = body.max_turns
    if body.persona:
        conv.persona = body.persona
    if body.language:
        conv.language = body.language
    conv.approved_by = body.officer_id
    conv.approved_at = utcnow()
    conv.escalation_reason = None
    case = db.get(Case, conv.case_id)
    if case and case.status == "PENDING_APPROVAL":
        case.status = "ACTIVE"
    log_audit(db, f"officer:{body.officer_id}", "APPROVE_ENGAGEMENT", "conversation", conv.id, {"autonomy": body.autonomy_enabled, "max_turns": conv.max_turns})
    db.commit()
    return {"status": conv.status, "autonomy_enabled": conv.autonomy_enabled}


@app.post("/api/conversations/{conversation_id}/pause")
def pause_conversation(conversation_id: int, db: Session = Depends(get_db), officer: str = Depends(require_officer)):
    conv = db.get(Conversation, conversation_id)
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    conv.status = "PAUSED"
    conv.autonomy_enabled = False
    log_audit(db, officer, "PAUSE_AI", "conversation", conv.id)
    db.commit()
    return {"status": "PAUSED"}


@app.post("/api/conversations/{conversation_id}/terminate")
def terminate_conversation(conversation_id: int, db: Session = Depends(get_db), officer: str = Depends(require_officer)):
    conv = db.get(Conversation, conversation_id)
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    conv.status = "COMPLETED"
    conv.autonomy_enabled = False
    log_audit(db, officer, "TERMINATE_ENGAGEMENT", "conversation", conv.id)
    db.commit()
    return {"status": "COMPLETED"}


@app.post("/api/conversations/{conversation_id}/manual-reply")
async def manual_reply(conversation_id: int, body: ManualReplyRequest, db: Session = Depends(get_db)):
    conv = db.get(Conversation, conversation_id)
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    # Manual takeover pauses AI automatically!
    conv.autonomy_enabled = False
    delivery_status = "SANDBOX_LOCAL"
    ext_id = ""
    err_detail = ""
    if not conv.is_lab_sandbox:
        adapter = adapters.get(conv.platform)
        receipt = await adapter.send_message(conv.external_conversation_id, body.text, {"website_url": conv.website_url})
        delivery_status = receipt.status
        ext_id = receipt.external_message_id
        if not receipt.success:
            err_detail = f"{receipt.error_code}: {receipt.error_message}"
            db.add(RawPlatformError(platform=conv.platform, conversation_id=conv.id, error_code=receipt.error_code, error_message=receipt.error_message))

    msg = append_raw_message(
        db,
        conversation_id=conv.id,
        case_id=conv.case_id,
        platform=conv.platform,
        direction="OUTGOING",
        sender_origin="INVESTIGATOR",
        external_message_id=ext_id,
        body=body.text,
        delivery_status=delivery_status,
        error_detail=err_detail,
    )
    log_audit(db, f"officer:{body.officer_id}", "MANUAL_TAKEOVER_REPLY", "raw_message", msg.id, {"delivery_status": delivery_status})
    db.commit()
    await ws_hub.broadcast("manual_reply", {"conversation_id": conv.id, "delivery_status": delivery_status})
    return {"message_id": msg.id, "delivery_status": delivery_status, "error_detail": err_detail}


@app.post("/api/conversations/{conversation_id}/sandbox-incoming")
async def sandbox_incoming(conversation_id: int, body: SandboxMessageRequest, db: Session = Depends(get_db)):
    """Explicitly labeled Lab Sandbox endpoint to test AI pivoting, extraction, Sentinel & correlation safely."""
    conv = db.get(Conversation, conversation_id)
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    if not conv.is_lab_sandbox:
        raise HTTPException(status_code=400, detail="Sandbox injection is restricted to is_lab_sandbox=True conversations.")
    raw_msg = append_raw_message(
        db,
        conversation_id=conv.id,
        case_id=conv.case_id,
        platform=conv.platform,
        direction="INCOMING",
        sender_origin="SUSPECT",
        body=body.text,
        external_message_id=f"sandbox-{int(utcnow().timestamp())}",
    )
    result = await orchestrator.process_incoming_message(db, conv, raw_msg, dispatch_live=False)
    await ws_hub.broadcast("message_ingested", {"conversation_id": conv.id, "platform": conv.platform, "result": result})
    return result


# =============================================================================
# ADAPTIVE E-COMMERCE INSPECTOR
# =============================================================================

@app.post("/api/ecommerce/inspect")
async def inspect_ecommerce(body: EcommerceInspectRequest, db: Session = Depends(get_db), officer: str = Depends(require_officer)):
    result = await adapters.ecommerce.inspect_and_interact(url=body.url, message_to_send=body.message_to_send)

    # Record immutable web snapshot onto Merkle hash
    snap_hash = sha256_text(f"{body.url}|{result.get('dom_digest', '')}|{result.get('screenshot_sha256', '')}")
    snap = RawWebSnapshot(
        conversation_id=body.conversation_id,
        case_id=body.case_id,
        url=body.url,
        page_title=result.get("page_title", ""),
        detection_tier=result.get("detection_tier", "TIER_1_DOM_A11Y"),
        dom_digest=result.get("dom_digest", ""),
        screenshot_path=result.get("screenshot_path", ""),
        screenshot_sha256=result.get("screenshot_sha256", ""),
        detected_elements_json=result.get("detected_elements", []),
        passive_artifacts_json=result.get("passive_artifacts", {}),
        barrier_detected=result.get("barrier_detected", ""),
        layout_drift_detected=bool(result.get("layout_drift_detected")),
        record_hash=snap_hash,
    )
    db.add(snap)

    # Feed discovered passive artifacts (UPI, phones, links) into the AI Extraction pipeline!
    conv_id = body.conversation_id
    if not conv_id:
        conv = Conversation(
            case_id=body.case_id,
            platform="ecommerce",
            external_conversation_id=body.url,
            suspect_account_id=body.url,
            suspect_display_name=result.get("page_title") or body.url,
            website_url=body.url,
            status="ACTIVE",
            autonomy_enabled=False,
            is_lab_sandbox=False,
            engagement_objective="Adaptive website intelligence capture & seller communication.",
            approved_by=officer,
            approved_at=utcnow(),
        )
        db.add(conv)
        db.flush()
        conv_id = conv.id
        snap.conversation_id = conv_id

    conv_obj = db.get(Conversation, conv_id)
    summary_text = f"Visited {body.url} | Page: {result.get('page_title', '')} | Artifacts: {result.get('passive_artifacts', {})}"
    if result.get("visible_excerpt"):
        summary_text += f"\n{result['visible_excerpt'][:700]}"
    raw_msg = append_raw_message(
        db,
        conversation_id=conv_id,
        case_id=body.case_id,
        platform="ecommerce",
        direction="INCOMING",
        sender_origin="SYSTEM",
        body=summary_text,
        delivery_status="RECORDED",
    )
    await orchestrator.process_incoming_message(db, conv_obj, raw_msg, dispatch_live=False)
    log_audit(db, officer, "ECOMMERCE_INSPECT", "web_snapshot", snap.id, {"url": body.url, "tier": snap.detection_tier, "drift": snap.layout_drift_detected})
    db.commit()
    return {**result, "snapshot_id": snap.id, "conversation_id": conv_id}


# =============================================================================
# GOVERNANCE: CORRECTIONS, CORRELATION GRAPH, REMARKS, AUDIT & CHAIN CHECK
# =============================================================================

@app.post("/api/indicators/{indicator_id}/review")
def review_indicator(indicator_id: int, body: IndicatorCorrectionRequest, db: Session = Depends(get_db)):
    ind = db.get(ExtractedIndicator, indicator_id)
    if not ind:
        raise HTTPException(status_code=404, detail="Indicator not found")
    # Overlay table preserves original AI extraction untouched
    corr = IndicatorCorrection(
        indicator_id=indicator_id,
        corrected_value=body.corrected_value,
        corrected_type=body.corrected_type,
        verification_status=body.verification_status,
        officer_id=body.officer_id,
        remarks=body.remarks,
    )
    db.add(corr)
    ind.human_verification = body.verification_status
    log_audit(db, f"officer:{body.officer_id}", "REVIEW_INDICATOR", "indicator", indicator_id, {"status": body.verification_status})
    db.commit()
    return {"ok": True, "human_verification": ind.human_verification}


@app.get("/api/correlations")
def get_correlations(db: Session = Depends(get_db)):
    edges = db.execute(select(CorrelationEdge).order_by(desc(CorrelationEdge.composite_score))).scalars().all()
    convs = {c.id: c for c in db.execute(select(Conversation)).scalars().all()}
    return {
        "nodes": [
            {
                "id": c.id,
                "label": f"{c.platform.upper()}: {c.suspect_account_id}",
                "platform": c.platform,
                "case_id": c.case_id,
                "status": c.status,
                "is_lab_sandbox": c.is_lab_sandbox,
            }
            for c in convs.values()
        ],
        "edges": [
            {
                "id": e.id,
                "source": e.source_conversation_id,
                "target": e.target_conversation_id,
                "match_tier": e.match_tier,
                "shared_indicator_type": e.shared_indicator_type,
                "shared_indicator_value": e.shared_indicator_value,
                "composite_score": e.composite_score,
                "rationale": e.rationale,
                "attribution_notice": e.attribution_notice,
                "human_verification": e.human_verification,
                "reviewed_by": e.reviewed_by,
            }
            for e in edges
        ],
    }


@app.post("/api/correlations/{edge_id}/review")
def review_correlation(edge_id: int, body: EdgeDecisionRequest, db: Session = Depends(get_db)):
    edge = db.get(CorrelationEdge, edge_id)
    if not edge:
        raise HTTPException(status_code=404, detail="Correlation edge not found")
    edge.human_verification = body.decision.upper()
    edge.reviewed_by = body.officer_id
    edge.reviewed_at = utcnow()
    log_audit(db, f"officer:{body.officer_id}", f"CORRELATION_{edge.human_verification}", "correlation_edge", edge_id)
    db.commit()
    return {"ok": True, "human_verification": edge.human_verification}


@app.post("/api/remarks")
def add_remark(body: RemarkRequest, db: Session = Depends(get_db)):
    r = InvestigatorRemark(case_id=body.case_id, conversation_id=body.conversation_id, officer_id=body.officer_id, remark=body.remark)
    db.add(r)
    db.flush()
    log_audit(db, f"officer:{body.officer_id}", "ADD_REMARK", "case", body.case_id, {"remark": body.remark[:100]})
    db.commit()
    return {"id": r.id}


@app.get("/api/audit")
def list_audit(limit: int = 80, db: Session = Depends(get_db)):
    rows = db.execute(select(AuditLog).order_by(desc(AuditLog.id)).limit(limit)).scalars().all()
    return [
        {
            "id": a.id,
            "actor": a.actor,
            "action": a.action,
            "entity_type": a.entity_type,
            "entity_id": a.entity_id,
            "details": a.details_json,
            "created_at": a.created_at.isoformat(),
        }
        for a in rows
    ]


@app.get("/api/evidence/verify-chain")
def verify_chain(db: Session = Depends(get_db)):
    return verify_raw_message_chain(db)


# =============================================================================
# FORENSIC EXPORTS (PDF / XLSX / CSV / SIGNED ZIP)
# =============================================================================

@app.get("/api/cases/{case_id}/export/{fmt}")
def export_case(case_id: int, fmt: str, db: Session = Depends(get_db)):
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    fmt = fmt.lower()
    if fmt == "pdf":
        data, h = generate_pdf_report(db, case_id)
        return Response(content=data, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{case.case_reference}_report.pdf"', "X-Evidence-SHA256": h})
    if fmt == "xlsx":
        data, h = generate_xlsx_workbook(db, case_id)
        return Response(content=data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers={"Content-Disposition": f'attachment; filename="{case.case_reference}_intel.xlsx"', "X-Evidence-SHA256": h})
    if fmt == "csv":
        data, h = generate_csv_indicators(db, case_id)
        return Response(content=data, media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{case.case_reference}_indicators.csv"', "X-Evidence-SHA256": h})
    if fmt == "zip":
        data, h = generate_evidence_zip(db, case_id)
        return Response(content=data, media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="{case.case_reference}_evidence_bundle.zip"', "X-Evidence-SHA256": h})
    raise HTTPException(status_code=400, detail="Supported formats: pdf, xlsx, csv, zip")


# =============================================================================
# SERVE SOC COMMAND CENTER FRONTEND
# =============================================================================

_FRONTEND_DIR = Path(__file__).resolve().parent.parent.parent / "frontend"
if not _FRONTEND_DIR.exists():
    _FRONTEND_DIR = Path("/app/frontend")

if _FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(_FRONTEND_DIR)), name="static")


@app.get("/")
def serve_dashboard():
    index_file = _FRONTEND_DIR / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return {"message": "NETRA-HIVE API running. Open /docs for OpenAPI UI."}
