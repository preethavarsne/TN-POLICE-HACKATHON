"""3-Tier Weighted Probabilistic Cross-Platform Intelligence Correlation Agent.

Crucial Requirement (g):
- Distinguishes EXACT hard-identifier matches from weaker quasi-ID or MO similarities.
- NEVER concludes multiple accounts belong to the same individual solely because they share an indicator.
"""
from __future__ import annotations

from difflib import SequenceMatcher
from typing import Dict, List, Set, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import Conversation, CorrelationEdge, ExtractedIndicator, RawMessage

# Tier 1: Hard Infrastructure Identifiers (Exact Match)
_TIER1_TYPES: Dict[str, float] = {
    "upi_id": 0.52,
    "bank_account": 0.55,
    "crypto_wallet": 0.55,
    "phone": 0.46,
    "email": 0.44,
    "domain": 0.40,
    "url": 0.42,
    "telegram_id": 0.38,
    "whatsapp_id": 0.42,
}

# Tier 2: Quasi-Identifiers / Prefix Overlap
_TIER2_TYPES: Set[str] = {"upi_id", "email", "name_alias", "organization"}


def _text_similarity(a: str, b: str) -> float:
    tokens_a = set(a.lower().split())
    tokens_b = set(b.lower().split())
    if not tokens_a or not tokens_b:
        return 0.0
    jaccard = len(tokens_a & tokens_b) / max(1, len(tokens_a | tokens_b))
    seq = SequenceMatcher(None, a.lower()[:300], b.lower()[:300]).ratio()
    return round(max(jaccard, seq), 3)


class CorrelationEngine:
    def correlate_conversation(self, db: Session, conversation_id: int) -> List[CorrelationEdge]:
        conv = db.get(Conversation, conversation_id)
        if not conv:
            return []

        src_inds = db.execute(
            select(ExtractedIndicator).where(ExtractedIndicator.conversation_id == conversation_id)
        ).scalars().all()
        other_inds = db.execute(
            select(ExtractedIndicator).where(ExtractedIndicator.conversation_id != conversation_id)
        ).scalars().all()

        existing: Set[Tuple[int, int, str, str]] = {
            (e.source_conversation_id, e.target_conversation_id, e.match_tier, e.shared_indicator_value)
            for e in db.execute(select(CorrelationEdge)).scalars().all()
        }

        created: List[CorrelationEdge] = []

        # --- Tier 1: Exact Hard-Identifier Matches ---
        for s in src_inds:
            if s.indicator_type not in _TIER1_TYPES:
                continue
            for o in other_inds:
                if o.indicator_type != s.indicator_type or o.normalized_value != s.normalized_value:
                    continue
                pair = (min(conversation_id, o.conversation_id), max(conversation_id, o.conversation_id))
                key = (pair[0], pair[1], "TIER_1_EXACT_HARD_ID", s.normalized_value)
                if key in existing:
                    continue
                existing.add(key)

                other_conv = db.get(Conversation, o.conversation_id)
                if not other_conv:
                    continue
                edge = CorrelationEdge(
                    source_conversation_id=pair[0],
                    target_conversation_id=pair[1],
                    source_case_id=conv.case_id if pair[0] == conv.id else other_conv.case_id,
                    target_case_id=other_conv.case_id if pair[1] == other_conv.id else conv.case_id,
                    match_tier="TIER_1_EXACT_HARD_ID",
                    shared_indicator_type=s.indicator_type,
                    shared_indicator_value=s.normalized_value,
                    composite_score=_TIER1_TYPES[s.indicator_type],
                    rationale=(
                        f"Exact {s.indicator_type} match ('{s.normalized_value}') observed across "
                        f"{conv.platform} (conv #{conv.id}, msg #{s.raw_message_id}) and "
                        f"{other_conv.platform} (conv #{other_conv.id}, msg #{o.raw_message_id}). "
                        f"Indicates shared technical/payment infrastructure."
                    ),
                    evidence_refs_json=[
                        {"conversation_id": conv.id, "platform": conv.platform, "raw_message_id": s.raw_message_id},
                        {"conversation_id": other_conv.id, "platform": other_conv.platform, "raw_message_id": o.raw_message_id},
                    ],
                )
                db.add(edge)
                created.append(edge)

        # --- Tier 2: Quasi-Identifier Prefix Similarity (e.g. pay.xyz@ybl vs pay.xyz@okaxis) ---
        for s in src_inds:
            if s.indicator_type not in _TIER2_TYPES:
                continue
            s_prefix = s.normalized_value.split("@")[0] if "@" in s.normalized_value else s.normalized_value
            if len(s_prefix) < 4:
                continue
            for o in other_inds:
                if o.indicator_type != s.indicator_type or o.normalized_value == s.normalized_value:
                    continue
                o_prefix = o.normalized_value.split("@")[0] if "@" in o.normalized_value else o.normalized_value
                sim = SequenceMatcher(None, s_prefix, o_prefix).ratio()
                if sim >= 0.82:
                    pair = (min(conversation_id, o.conversation_id), max(conversation_id, o.conversation_id))
                    label = f"{s_prefix}~{o_prefix}"
                    key = (pair[0], pair[1], "TIER_2_QUASI_ID", label)
                    if key in existing:
                        continue
                    existing.add(key)
                    other_conv = db.get(Conversation, o.conversation_id)
                    if not other_conv:
                        continue
                    edge = CorrelationEdge(
                        source_conversation_id=pair[0],
                        target_conversation_id=pair[1],
                        source_case_id=conv.case_id if pair[0] == conv.id else other_conv.case_id,
                        target_case_id=other_conv.case_id if pair[1] == other_conv.id else conv.case_id,
                        match_tier="TIER_2_QUASI_ID",
                        shared_indicator_type=s.indicator_type,
                        shared_indicator_value=label,
                        composite_score=round(0.24 * sim, 3),
                        rationale=(
                            f"Quasi-identifier similarity ({sim:.2f}) between '{s.normalized_value}' ({conv.platform}) "
                            f"and '{o.normalized_value}' ({other_conv.platform}). Weaker association — verify manually."
                        ),
                        evidence_refs_json=[
                            {"conversation_id": conv.id, "raw_message_id": s.raw_message_id},
                            {"conversation_id": other_conv.id, "raw_message_id": o.raw_message_id},
                        ],
                    )
                    db.add(edge)
                    created.append(edge)

        # --- Tier 3: Behavioural Script / Narrative Reuse ---
        src_msgs = " ".join(
            m.body
            for m in db.execute(
                select(RawMessage).where(
                    RawMessage.conversation_id == conversation_id,
                    RawMessage.sender_origin == "SUSPECT",
                )
            ).scalars().all()
        )
        if len(src_msgs) >= 40:
            other_convs = db.execute(select(Conversation).where(Conversation.id != conversation_id)).scalars().all()
            for other in other_convs:
                other_msgs = " ".join(
                    m.body
                    for m in db.execute(
                        select(RawMessage).where(
                            RawMessage.conversation_id == other.id,
                            RawMessage.sender_origin == "SUSPECT",
                        )
                    ).scalars().all()
                )
                if len(other_msgs) < 40:
                    continue
                sim = _text_similarity(src_msgs, other_msgs)
                if sim >= 0.45:
                    pair = (min(conversation_id, other.id), max(conversation_id, other.id))
                    key = (pair[0], pair[1], "TIER_3_BEHAVIOURAL_MO", "script_similarity")
                    if key in existing:
                        continue
                    existing.add(key)
                    edge = CorrelationEdge(
                        source_conversation_id=pair[0],
                        target_conversation_id=pair[1],
                        source_case_id=conv.case_id if pair[0] == conv.id else other.case_id,
                        target_case_id=other.case_id if pair[1] == other.id else conv.case_id,
                        match_tier="TIER_3_BEHAVIOURAL_MO",
                        shared_indicator_type="narrative_similarity",
                        shared_indicator_value="script_similarity",
                        composite_score=round(0.20 * sim, 3),
                        rationale=(
                            f"Fraud narrative / script similarity ({sim:.2f}) between {conv.platform} conv #{conv.id} "
                            f"and {other.platform} conv #{other.id}. Weak behavioural lead only."
                        ),
                        evidence_refs_json=[
                            {"conversation_id": conv.id, "platform": conv.platform},
                            {"conversation_id": other.id, "platform": other.platform},
                        ],
                    )
                    db.add(edge)
                    created.append(edge)

        db.flush()
        return created
