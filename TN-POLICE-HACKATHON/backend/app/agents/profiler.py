"""Cybercrime Modus Operandi (MO) Analysis & Suspect Account Profiling Agent."""
from __future__ import annotations

import re
from typing import Dict, List, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import (
    AccountProfile,
    ContradictionFinding,
    Conversation,
    CorrelationEdge,
    ExtractedIndicator,
    RawMessage,
)

# India-focused Cybercrime MO Taxonomy with interpretable signal phrases
_MO_RULES: List[Tuple[str, List[re.Pattern[str]], str]] = [
    (
        "Online Investment & Trading Fraud",
        [
            re.compile(r"\b(guaranteed\s+(?:profit|return)|trading\s+group|vip\s+group|crypto\s+profit|stock\s+tip|double\s+your\s+money)\b", re.I),
            re.compile(r"\b(daily\s+return|withdrawal\s+fee|demat\s+bonus|forex)\b", re.I),
        ],
        "Promises unusually high or guaranteed returns and steers victims toward VIP trading/deposit channels.",
    ),
    (
        "Task-Based Scam",
        [
            re.compile(r"\b(like\s+youtube|google\s+map\s+review|rating\s+task|prepaid\s+task|complete\s+task|part[- ]time\s+task)\b", re.I),
            re.compile(r"\b(small\s+payout|commission\s+per\s+task|receptionist)\b", re.I),
        ],
        "Offers paid micro-tasks (reviews/likes) escalating to prepaid 'VIP' deposits.",
    ),
    (
        "Fake Employment & Recruitment Scam",
        [
            re.compile(r"\b(job\s+offer|work\s+from\s+home|registration\s+fee|interview\s+selected|hr\s+manager|salary\s+per\s+day)\b", re.I),
            re.compile(r"\b(data\s+entry|offer\s+letter|joining\s+fee)\b", re.I),
        ],
        "Presents unsolicited job offers requiring upfront registration/verification fees.",
    ),
    (
        "Fraudulent E-Commerce Activity",
        [
            re.compile(r"\b(prepaid\s+only|no\s+cod|flash\s+sale|90%\s+off|clearance\s+sale|courier\s+charge|advance\s+payment)\b", re.I),
            re.compile(r"\b(order\s+confirm|seller\s+upi|tracking\s+pending|qr\s+code\s+refund)\b", re.I),
        ],
        "Lures buyers with steep discounts or advance-only payments via personal UPI/QR.",
    ),
    (
        "Customer-Care Impersonation",
        [
            re.compile(r"\b(customer\s+care|helpline|kyc\s+update|account\s+blocked|anydesk|teamviewer|remote\s+access|refund\s+department)\b", re.I),
        ],
        "Poses as support staff attempting urgent KYC, remote-access, or refund manipulation.",
    ),
    (
        "Loan & Financial-Service Fraud",
        [
            re.compile(r"\b(instant\s+loan|no\s+cibil|processing\s+fee|loan\s+approved|disbursement\s+fee|noc\s+charge)\b", re.I),
        ],
        "Offers instant zero-credit-check loans demanding advance processing or insurance fees.",
    ),
    (
        "Digital Arrest / Authority Impersonation",
        [
            re.compile(r"\b(digital\s+arrest|fedex|customs\s+parcel|narcotics|cyber\s+cell|arrest\s+warrant|verification\s+account)\b", re.I),
        ],
        "Uses fear/authority claims (customs/police/parcel) to pressure urgent fund transfers.",
    ),
]


def _infer_phase(text: str, ind_types: set) -> str:
    if re.search(r"\b(urgent|last\s+chance|blocked|penalty|immediate)\b", text, re.I):
        return "URGENCY_COERCION"
    if "upi_id" in ind_types or "bank_account" in ind_types or "crypto_wallet" in ind_types:
        return "PAYMENT_SOLICITATION"
    if "telegram_id" in ind_types or "whatsapp_id" in ind_types:
        return "CHANNEL_MIGRATION"
    if re.search(r"\b(profit|offer|discount|salary|loan|return)\b", text, re.I):
        return "LURE_HOOK"
    return "INITIAL_CONTACT"


class ProfilingAgent:
    def update_profile(self, db: Session, conversation_id: int) -> AccountProfile:
        conv = db.get(Conversation, conversation_id)
        assert conv is not None

        suspect_msgs = db.execute(
            select(RawMessage)
            .where(RawMessage.conversation_id == conversation_id, RawMessage.sender_origin == "SUSPECT")
            .order_by(RawMessage.id.asc())
        ).scalars().all()
        all_text = "\n".join(m.body for m in suspect_msgs)

        indicators = db.execute(
            select(ExtractedIndicator).where(ExtractedIndicator.conversation_id == conversation_id)
        ).scalars().all()
        contradictions = db.execute(
            select(ContradictionFinding).where(ContradictionFinding.conversation_id == conversation_id)
        ).scalars().all()
        edges = db.execute(
            select(CorrelationEdge).where(
                (CorrelationEdge.source_conversation_id == conversation_id)
                | (CorrelationEdge.target_conversation_id == conversation_id)
            )
        ).scalars().all()

        # Score MO categories with evidence excerpts
        best_cat = "Unclassified / Gathering Evidence"
        best_hits = 0
        findings: List[Dict[str, str]] = []
        for category, patterns, desc in _MO_RULES:
            hits = 0
            for pat in patterns:
                for m in suspect_msgs:
                    match = pat.search(m.body)
                    if match:
                        hits += 1
                        findings.append(
                            {
                                "category": category,
                                "pattern": match.group(0),
                                "raw_message_id": str(m.id),
                                "reason": desc,
                            }
                        )
            if hits > best_hits:
                best_hits = hits
                best_cat = category

        mo_conf = min(0.94, 0.35 + 0.18 * best_hits) if best_hits > 0 else 0.15
        ind_types = {i.indicator_type for i in indicators}
        mo_phase = _infer_phase(all_text, ind_types)

        def _fmt(types: set) -> List[Dict]:
            return [
                {
                    "type": i.indicator_type,
                    "value": i.raw_value,
                    "epistemic": i.epistemic_class,
                    "raw_message_id": i.raw_message_id,
                    "verification": i.human_verification,
                }
                for i in indicators
                if i.indicator_type in types
            ]

        unresolved: List[str] = []
        if "upi_id" not in ind_types and "bank_account" not in ind_types:
            unresolved.append("Primary payment destination (UPI/bank/crypto) not yet disclosed.")
        if "phone" not in ind_types:
            unresolved.append("No direct telephone number observed.")
        if "url" not in ind_types:
            unresolved.append("No website or external portal URL captured.")
        if contradictions:
            unresolved.append(f"{len(contradictions)} contradiction(s) require manual clarification.")

        followup: List[str] = [
            "Treat profile as investigative intelligence — verify all leads before attribution.",
        ]
        if any(i.indicator_type in ("upi_id", "bank_account") for i in indicators):
            followup.append("Prepare lawful NPCI / Bank Nodal Officer requisition for disclosed payment IDs.")
        if any(i.indicator_type == "domain" for i in indicators):
            followup.append("Perform authorized passive WHOIS/TLS inspection on disclosed domains.")
        if edges:
            followup.append(f"Review {len(edges)} cross-platform correlation edge(s) for Accept/Reject decision.")

        summary = (
            f"Account '{conv.suspect_account_id}' on {conv.platform.upper()} exhibits indicators aligned with "
            f"'{best_cat}' (phase: {mo_phase}, {len(indicators)} extracted indicator(s), "
            f"{len(contradictions)} contradiction(s), {len(edges)} cross-platform match(es)). "
            "All AI assessments remain subject to investigator verification."
        )

        profile = db.execute(
            select(AccountProfile).where(AccountProfile.conversation_id == conversation_id)
        ).scalar_one_or_none()
        if not profile:
            profile = AccountProfile(
                conversation_id=conversation_id,
                case_id=conv.case_id,
                platform=conv.platform,
                suspect_account_id=conv.suspect_account_id,
            )
            db.add(profile)

        profile.suggested_fraud_category = best_cat
        profile.mo_confidence = round(mo_conf, 2)
        profile.mo_phase = mo_phase
        profile.behavioural_findings_json = findings[:20]
        profile.disclosed_identity_json = _fmt({"name_alias", "location", "organization"})
        profile.financial_identifiers_json = _fmt({"upi_id", "bank_account", "ifsc", "crypto_wallet"})
        profile.contact_identifiers_json = _fmt({"phone", "email", "social_handle", "telegram_id", "whatsapp_id"})
        profile.associated_urls_json = _fmt({"url", "domain"})
        profile.unresolved_questions_json = unresolved
        profile.recommended_followup_json = followup
        profile.summary_text = summary

        db.flush()
        return profile
