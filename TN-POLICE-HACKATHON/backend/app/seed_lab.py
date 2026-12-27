"""Clearly-Badged Lab Sandbox Seeder (Development & Demo Walkthrough Only).

NOTE (Key Condition D.1):
These records are explicitly marked `is_lab_sandbox=True` so evaluators can
immediately verify extraction, contradiction detection, cross-platform correlation,
and forensic export — NEVER misrepresented as live social-media integrations.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from .agents.orchestrator import HiveOrchestrator
from .db import Case, Conversation, append_raw_message, log_audit, utcnow


async def seed_lab_demo(db: Session, orchestrator: HiveOrchestrator) -> dict:
    existing = db.execute(select(Case).where(Case.case_reference == "LAB-TN-2026-001")).scalar_one_or_none()
    if existing:
        return {"seeded": False, "message": "Lab Sandbox case LAB-TN-2026-001 already exists.", "case_id": existing.id}

    case = Case(
        case_reference="LAB-TN-2026-001",
        title="[LAB SANDBOX] Cross-Platform VIP Investment & E-Commerce Fraud Drill",
        suspected_category="Online Investment & Trading Fraud",
        background_info="Authorized hackathon sandbox drill demonstrating Telegram + WhatsApp + E-Commerce correlation using synthetic test personas.",
        prior_references="NCRP-TEST-8841",
        is_lab_sandbox=True,
        status="ACTIVE",
    )
    db.add(case)
    db.flush()

    # Conversation 1: Telegram VIP Investment Task Lure (with Tanglish + Contradiction!)
    conv_tg = Conversation(
        case_id=case.id,
        platform="telegram",
        external_conversation_id="lab_tg_1001",
        suspect_account_id="@fastprofit_vip_test",
        suspect_display_name="Lab Test Account (TG)",
        connected_account_ref="LAB_SANDBOX_BOT",
        is_lab_sandbox=True,
        status="ACTIVE",
        autonomy_enabled=True,
        engagement_objective="Identify payment UPI, website URL, and backup contacts safely.",
        persona="cautious_citizen",
        language="auto",
        max_turns=12,
        approved_by="SI_DEMO_OFFICER",
        approved_at=utcnow(),
    )
    db.add(conv_tg)
    db.flush()

    tg_turns = [
        "Hi bro, my name is Demo User Alpha from TestCity North. Join our VIP group for guaranteed profit daily! Like YouTube task earns ₹1500 per day.",
        "Registration fee ₹999 pay to demo.pay01@ybl or check https://demo-portal.example/vip . Backup number +91 90000 00001 email demo.seller@example.com.",
        "Actually team office is in TestCity South now. Send next VIP task deposit to demo.backup02@okaxis for faster approval.",
    ]
    for t in tg_turns:
        m = append_raw_message(
            db,
            conversation_id=conv_tg.id,
            case_id=case.id,
            platform="telegram",
            direction="INCOMING",
            sender_origin="SUSPECT",
            body=t,
            external_message_id=f"lab-tg-{conv_tg.id}-{len(t)}",
        )
        await orchestrator.process_incoming_message(db, conv_tg, m, dispatch_live=False)

    # Conversation 2: WhatsApp Fraudulent E-Commerce Pivot sharing SAME dummy UPI & Phone!
    conv_wa = Conversation(
        case_id=case.id,
        platform="whatsapp",
        external_conversation_id="lab_wa_2002",
        suspect_account_id="+919000000001",
        suspect_display_name="Lab Test Seller (WA)",
        connected_account_ref="LAB_SANDBOX_WA",
        is_lab_sandbox=True,
        status="ACTIVE",
        autonomy_enabled=True,
        engagement_objective="Verify seller claims and detect shared payment infrastructure.",
        persona="bargain_buyer",
        language="auto",
        max_turns=12,
        approved_by="SI_DEMO_OFFICER",
        approved_at=utcnow(),
    )
    db.add(conv_wa)
    db.flush()

    wa_turns = [
        "Hello! Clearance sale 90% off laptops, prepaid only no COD. Urgent offer ends tonight.",
        "Transfer booking amount via GPay to demo.pay01@ybl or contact team https://demo-portal.example/store",
    ]
    for t in wa_turns:
        m = append_raw_message(
            db,
            conversation_id=conv_wa.id,
            case_id=case.id,
            platform="whatsapp",
            direction="INCOMING",
            sender_origin="SUSPECT",
            body=t,
            external_message_id=f"lab-wa-{conv_wa.id}-{len(t)}",
        )
        await orchestrator.process_incoming_message(db, conv_wa, m, dispatch_live=False)

    log_audit(db, "system", "SEED_LAB_SANDBOX", "case", case.id, {"note": "Clearly badged synthetic sandbox data."})
    db.commit()
    return {"seeded": True, "case_id": case.id, "conversations": [conv_tg.id, conv_wa.id]}
