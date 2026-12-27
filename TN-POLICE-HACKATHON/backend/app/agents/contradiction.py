"""Bi-Temporal Fact Graph & Contradiction / Deception Analysis Agent."""
from __future__ import annotations

from typing import Dict, List

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import ContradictionFinding, ExtractedIndicator

# Attributes expected to remain consistent unless suspect is shifting stories
_TRACKED_ATTRIBUTES: Dict[str, str] = {
    "location": "Claimed Location",
    "name_alias": "Disclosed Name / Alias",
    "organization": "Claimed Company / Organization",
    "upi_id": "Payment UPI ID",
    "bank_account": "Bank Account Number",
}


class ContradictionDetector:
    def analyze_conversation(self, db: Session, case_id: int, conversation_id: int) -> List[ContradictionFinding]:
        rows = db.execute(
            select(ExtractedIndicator)
            .where(ExtractedIndicator.conversation_id == conversation_id)
            .order_by(ExtractedIndicator.id.asc())
        ).scalars().all()

        existing_pairs = {
            (c.attribute, c.first_value, c.conflicting_value)
            for c in db.execute(
                select(ContradictionFinding).where(ContradictionFinding.conversation_id == conversation_id)
            ).scalars().all()
        }

        first_seen: Dict[str, ExtractedIndicator] = {}
        new_findings: List[ContradictionFinding] = []

        for ind in rows:
            if ind.indicator_type not in _TRACKED_ATTRIBUTES:
                continue
            if ind.indicator_type not in first_seen:
                first_seen[ind.indicator_type] = ind
                continue

            baseline = first_seen[ind.indicator_type]
            if ind.normalized_value != baseline.normalized_value:
                pair_key = (ind.indicator_type, baseline.raw_value, ind.raw_value)
                if pair_key in existing_pairs:
                    continue
                existing_pairs.add(pair_key)

                severity = "HIGH" if ind.indicator_type in ("upi_id", "bank_account") else "MEDIUM"
                label = _TRACKED_ATTRIBUTES[ind.indicator_type]
                finding = ContradictionFinding(
                    case_id=case_id,
                    conversation_id=conversation_id,
                    attribute=ind.indicator_type,
                    first_value=baseline.raw_value,
                    first_message_id=baseline.raw_message_id,
                    conflicting_value=ind.raw_value,
                    conflicting_message_id=ind.raw_message_id,
                    severity=severity,
                    explanation=(
                        f"{label} shifted from '{baseline.raw_value}' (msg #{baseline.raw_message_id}) "
                        f"to '{ind.raw_value}' (msg #{ind.raw_message_id}). Treat as deception/mule-rotation lead pending review."
                    ),
                )
                db.add(finding)
                new_findings.append(finding)

        db.flush()
        return new_findings
