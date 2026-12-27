"""Forensic Investigation Reporting & Evidence Export Engine.

Produces:
1. Investigator-readable PDF Investigation Dossier (ReportLab) with SHA-256 hash & BSA 2023 Sec. 63 template.
2. Multi-sheet XLSX Intelligence Workbook (OpenPyXL).
3. Structured CSV Indicators Export.
4. Tamper-evident Evidence Bundle ZIP containing raw records + AI outputs + `manifest.sha256`.
"""
from __future__ import annotations

import csv
import io
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from openpyxl import Workbook
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from .crypto_vault import sha256_bytes
from .db import (
    AccountProfile,
    AuditLog,
    Case,
    ContradictionFinding,
    Conversation,
    CorrelationEdge,
    ExtractedIndicator,
    InvestigatorRemark,
    RawMessage,
    RawWebSnapshot,
    verify_raw_message_chain,
)


def _export_dir(path_str: str) -> Path:
    d = Path(path_str)
    d.mkdir(parents=True, exist_ok=True)
    return d


def generate_csv_indicators(db: Session, case_id: int) -> tuple[bytes, str]:
    inds = db.execute(
        select(ExtractedIndicator).where(ExtractedIndicator.case_id == case_id).order_by(ExtractedIndicator.id.asc())
    ).scalars().all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Indicator_ID", "Case_ID", "Conversation_ID", "Platform", "Type",
        "Raw_Value", "Normalized_Value", "Epistemic_Class", "Confidence",
        "Raw_Message_ID", "Span_Start", "Span_End", "Source_Excerpt", "Human_Verification", "Created_UTC",
    ])
    for i in inds:
        writer.writerow([
            i.id, i.case_id, i.conversation_id, i.platform, i.indicator_type,
            i.raw_value, i.normalized_value, i.epistemic_class, i.confidence,
            i.raw_message_id, i.span_start, i.span_end, i.source_excerpt, i.human_verification,
            i.created_at.isoformat(),
        ])
    data = buf.getvalue().encode("utf-8-sig")
    return data, sha256_bytes(data)


def generate_xlsx_workbook(db: Session, case_id: int) -> tuple[bytes, str]:
    case = db.get(Case, case_id)
    convs = db.execute(select(Conversation).where(Conversation.case_id == case_id)).scalars().all()
    msgs = db.execute(select(RawMessage).where(RawMessage.case_id == case_id).order_by(RawMessage.id.asc())).scalars().all()
    inds = db.execute(select(ExtractedIndicator).where(ExtractedIndicator.case_id == case_id)).scalars().all()
    edges = db.execute(
        select(CorrelationEdge).where(
            (CorrelationEdge.source_case_id == case_id) | (CorrelationEdge.target_case_id == case_id)
        )
    ).scalars().all()
    profiles = db.execute(select(AccountProfile).where(AccountProfile.case_id == case_id)).scalars().all()
    audit = db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(250)).scalars().all()

    wb = Workbook()

    # Sheet 1: Case Overview
    ws = wb.active
    ws.title = "Case_Overview"
    ws.append(["Field", "Value"])
    if case:
        ws.append(["Case Reference", case.case_reference])
        ws.append(["Title", case.title])
        ws.append(["Suspected Category", case.suspected_category])
        ws.append(["Status", case.status])
        ws.append(["Is Lab Sandbox", str(case.is_lab_sandbox)])
        ws.append(["Background Info", case.background_info])
        ws.append(["Export Time (UTC)", datetime.now(timezone.utc).isoformat()])
    chain = verify_raw_message_chain(db)
    ws.append(["Merkle Chain Valid", str(chain["valid"])])
    ws.append(["Merkle Root SHA-256", chain["root_hash"]])

    # Sheet 2: Conversations
    ws_c = wb.create_sheet("Conversations")
    ws_c.append(["Conv_ID", "Platform", "Suspect_Account", "Status", "AI_Turns", "Objective", "Approved_By", "Sandbox"])
    for c in convs:
        ws_c.append([c.id, c.platform, c.suspect_account_id, c.status, c.ai_turns_taken, c.engagement_objective, c.approved_by or "", str(c.is_lab_sandbox)])

    # Sheet 3: Raw Messages (Immutable Layer)
    ws_m = wb.create_sheet("Raw_Evidence_Messages")
    ws_m.append(["Msg_ID", "Conv_ID", "Platform", "Direction", "Origin", "Body", "Delivery_Status", "Recorded_UTC", "SHA256_Hash"])
    for m in msgs:
        ws_m.append([m.id, m.conversation_id, m.platform, m.direction, m.sender_origin, m.body, m.delivery_status, m.recorded_at.isoformat(), m.record_hash])

    # Sheet 4: Extracted Indicators
    ws_i = wb.create_sheet("Extracted_Indicators")
    ws_i.append(["ID", "Platform", "Conv_ID", "Type", "Value", "Normalized", "Epistemic_Class", "Conf", "Msg_ID", "Verification", "Excerpt"])
    for i in inds:
        ws_i.append([i.id, i.platform, i.conversation_id, i.indicator_type, i.raw_value, i.normalized_value, i.epistemic_class, i.confidence, i.raw_message_id, i.human_verification, i.source_excerpt])

    # Sheet 5: Cross-Platform Correlations
    ws_e = wb.create_sheet("Correlations")
    ws_e.append(["Edge_ID", "Source_Conv", "Target_Conv", "Tier", "Type", "Value", "Score", "Verification", "Rationale", "Notice"])
    for e in edges:
        ws_e.append([e.id, e.source_conversation_id, e.target_conversation_id, e.match_tier, e.shared_indicator_type, e.shared_indicator_value, e.composite_score, e.human_verification, e.rationale, e.attribution_notice])

    # Sheet 6: Suspect Profiles
    ws_p = wb.create_sheet("Account_Profiles")
    ws_p.append(["Conv_ID", "Platform", "Account", "Suggested_MO", "Confidence", "Phase", "Summary", "Verification"])
    for p in profiles:
        ws_p.append([p.conversation_id, p.platform, p.suspect_account_id, p.suggested_fraud_category, p.mo_confidence, p.mo_phase, p.summary_text, p.human_verification])

    # Sheet 7: Audit Log
    ws_a = wb.create_sheet("Audit_Log")
    ws_a.append(["Audit_ID", "Actor", "Action", "Entity", "Entity_ID", "Details", "Timestamp_UTC"])
    for a in audit:
        ws_a.append([a.id, a.actor, a.action, a.entity_type, a.entity_id, json.dumps(a.details_json), a.created_at.isoformat()])

    out = io.BytesIO()
    wb.save(out)
    data = out.getvalue()
    return data, sha256_bytes(data)


def generate_pdf_report(db: Session, case_id: int) -> tuple[bytes, str]:
    case = db.get(Case, case_id)
    convs = db.execute(select(Conversation).where(Conversation.case_id == case_id)).scalars().all()
    msgs = db.execute(select(RawMessage).where(RawMessage.case_id == case_id).order_by(RawMessage.id.asc())).scalars().all()
    inds = db.execute(select(ExtractedIndicator).where(ExtractedIndicator.case_id == case_id)).scalars().all()
    contras = db.execute(select(ContradictionFinding).where(ContradictionFinding.case_id == case_id)).scalars().all()
    edges = db.execute(
        select(CorrelationEdge).where(
            (CorrelationEdge.source_case_id == case_id) | (CorrelationEdge.target_case_id == case_id)
        )
    ).scalars().all()
    profiles = db.execute(select(AccountProfile).where(AccountProfile.case_id == case_id)).scalars().all()
    remarks = db.execute(select(InvestigatorRemark).where(InvestigatorRemark.case_id == case_id)).scalars().all()
    chain = verify_raw_message_chain(db)

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.5 * cm, rightMargin=1.5 * cm, topMargin=1.5 * cm, bottomMargin=1.5 * cm)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("TitleDark", parent=styles["Heading1"], textColor=colors.HexColor("#0f172a"), fontSize=16)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], textColor=colors.HexColor("#0b4a6f"), fontSize=12, spaceBefore=10)
    small = ParagraphStyle("Small", parent=styles["Normal"], fontSize=8, leading=10)
    body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9, leading=12)

    export_utc = datetime.now(timezone.utc).isoformat()
    elems = [
        Paragraph("NETRA-HIVE — Cybercrime Investigation & Forensic Evidence Report", title_style),
        Paragraph(f"<b>Exported (UTC):</b> {export_utc} &nbsp;|&nbsp; <b>Merkle Chain Status:</b> {'VALID' if chain['valid'] else 'BROKEN'}", small),
        Paragraph(f"<b>Merkle Root SHA-256:</b> {chain['root_hash']}", small),
        Spacer(1, 0.3 * cm),
    ]

    if case:
        sandbox_badge = " [LAB SANDBOX TEST DATA]" if case.is_lab_sandbox else " [LIVE CASE]"
        elems.append(Paragraph("1. Case Information", h2))
        case_tbl = Table(
            [
                ["Case Reference", f"{case.case_reference}{sandbox_badge}"],
                ["Title", case.title],
                ["Suspected Category", case.suspected_category],
                ["Status", case.status],
                ["Background Info", case.background_info or "—"],
                ["Prior References", case.prior_references or "—"],
            ],
            colWidths=[4.2 * cm, 13.8 * cm],
        )
        case_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        elems.append(case_tbl)

    elems.append(Paragraph("2. Platforms, Accounts & Suggested MO Profiles", h2))
    prof_rows = [["Conv", "Platform", "Account", "Suggested Fraud Category", "Conf", "Phase"]]
    for p in profiles:
        prof_rows.append([str(p.conversation_id), p.platform.upper(), p.suspect_account_id[:28], p.suggested_fraud_category[:34], f"{p.mo_confidence:.2f}", p.mo_phase])
    if len(prof_rows) == 1:
        prof_rows.append(["—", "—", "No profiles yet", "—", "—", "—"])
    p_tbl = Table(prof_rows, colWidths=[1.3 * cm, 2.3 * cm, 3.6 * cm, 5.8 * cm, 1.5 * cm, 3.5 * cm])
    p_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b4a6f")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 7.8),
    ]))
    elems.append(p_tbl)

    elems.append(Paragraph("3. Extracted Investigative Indicators (Evidence-Linked)", h2))
    ind_rows = [["Type", "Value", "Epistemic Label", "Msg Ref", "Status"]]
    for i in inds[:60]:
        ind_rows.append([i.indicator_type, i.raw_value[:42], i.epistemic_class, f"#{i.raw_message_id}", i.human_verification])
    if len(ind_rows) == 1:
        ind_rows.append(["—", "No indicators extracted yet", "—", "—", "—"])
    i_tbl = Table(ind_rows, colWidths=[2.8 * cm, 6.8 * cm, 3.8 * cm, 1.8 * cm, 2.8 * cm])
    i_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
    ]))
    elems.append(i_tbl)

    elems.append(Paragraph("4. Cross-Platform Correlations (Leads — Not Conclusive Attribution)", h2))
    if edges:
        for e in edges[:20]:
            elems.append(Paragraph(
                f"• <b>[{e.match_tier}]</b> {e.shared_indicator_type}=<code>{e.shared_indicator_value}</code> "
                f"(score {e.composite_score:.2f}, status: <b>{e.human_verification}</b>) — {e.rationale}",
                small,
            ))
    else:
        elems.append(Paragraph("No cross-platform correlation edges recorded for this case yet.", small))

    if contras:
        elems.append(Paragraph("5. Contradictions & Claim Shifts", h2))
        for c in contras:
            elems.append(Paragraph(f"• <b>[{c.severity}]</b> {c.explanation}", small))

    elems.append(Paragraph("6. Immutable Conversation Timeline (Original Records)", h2))
    for m in msgs[:45]:
        tag = f"[#{m.id} | {m.platform.upper()} | {m.sender_origin} | {m.delivery_status} | {m.recorded_at.strftime('%Y-%m-%d %H:%M:%S UTC')}]"
        safe_body = m.body.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        elems.append(Paragraph(f"<b>{tag}</b><br/>{safe_body}<br/><font color='#64748b'>SHA-256: {m.record_hash[:32]}…</font>", small))
        elems.append(Spacer(1, 0.1 * cm))

    if remarks:
        elems.append(Paragraph("7. Investigator Remarks & Follow-Up", h2))
        for r in remarks:
            elems.append(Paragraph(f"• <b>{r.officer_id}</b> ({r.created_at.strftime('%Y-%m-%d %H:%M UTC')}): {r.remark}", body))

    elems.append(Spacer(1, 0.4 * cm))
    elems.append(Paragraph("8. Electronic Evidence Certificate Placeholder (BSA 2023 Section 63)", h2))
    elems.append(Paragraph(
        "I hereby certify that the electronic conversation records, extracted indicator metadata, and SHA-256 hashes "
        "contained in this dossier were preserved from the authorized NETRA-HIVE evidentiary ledger in the ordinary course "
        "of cybercrime investigation. AI-generated summaries, MO classifications, and correlation edges represent "
        "investigative leads subject to independent verification. <br/><br/>"
        "<b>Certifying Officer Signature / Badge:</b> ____________________________ &nbsp;&nbsp; <b>Date:</b> _______________",
        small,
    ))

    doc.build(elems)
    data = buf.getvalue()
    return data, sha256_bytes(data)


def generate_evidence_zip(db: Session, case_id: int) -> tuple[bytes, str]:
    """Create a complete signed evidence bundle ZIP with manifest.sha256."""
    pdf_bytes, pdf_hash = generate_pdf_report(db, case_id)
    xlsx_bytes, xlsx_hash = generate_xlsx_workbook(db, case_id)
    csv_bytes, csv_hash = generate_csv_indicators(db, case_id)

    msgs = db.execute(select(RawMessage).where(RawMessage.case_id == case_id).order_by(RawMessage.id.asc())).scalars().all()
    raw_json = json.dumps(
        [
            {
                "id": m.id,
                "conversation_id": m.conversation_id,
                "platform": m.platform,
                "direction": m.direction,
                "sender_origin": m.sender_origin,
                "external_message_id": m.external_message_id,
                "body": m.body,
                "delivery_status": m.delivery_status,
                "recorded_at": m.recorded_at.isoformat(),
                "prev_hash": m.prev_hash,
                "record_hash": m.record_hash,
            }
            for m in msgs
        ],
        indent=2,
        ensure_ascii=False,
    ).encode("utf-8")
    raw_hash = sha256_bytes(raw_json)

    snaps = db.execute(select(RawWebSnapshot).where(RawWebSnapshot.case_id == case_id)).scalars().all()
    web_json = json.dumps(
        [
            {
                "id": s.id,
                "url": s.url,
                "page_title": s.page_title,
                "detection_tier": s.detection_tier,
                "barrier_detected": s.barrier_detected,
                "layout_drift_detected": s.layout_drift_detected,
                "passive_artifacts": s.passive_artifacts_json,
                "screenshot_sha256": s.screenshot_sha256,
                "captured_at": s.captured_at.isoformat(),
            }
            for s in snaps
        ],
        indent=2,
    ).encode("utf-8")
    web_hash = sha256_bytes(web_json)

    manifest = {
        "export_utc": datetime.now(timezone.utc).isoformat(),
        "case_id": case_id,
        "merkle_chain_verification": verify_raw_message_chain(db),
        "files_sha256": {
            "investigation_report.pdf": pdf_hash,
            "intelligence_workbook.xlsx": xlsx_hash,
            "extracted_indicators.csv": csv_hash,
            "raw_messages_immutable.json": raw_hash,
            "web_snapshots.json": web_hash,
        },
    }
    manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("investigation_report.pdf", pdf_bytes)
        zf.writestr("intelligence_workbook.xlsx", xlsx_bytes)
        zf.writestr("extracted_indicators.csv", csv_bytes)
        zf.writestr("raw_messages_immutable.json", raw_json)
        zf.writestr("web_snapshots.json", web_json)
        zf.writestr("manifest.sha256.json", manifest_bytes)
    zdata = zbuf.getvalue()
    return zdata, sha256_bytes(zdata)
